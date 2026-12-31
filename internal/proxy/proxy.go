// Package proxy opens one port per app, admits signed-in users only, and
// forwards their requests to the app.
package proxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MrCruello/passkey-gateway/internal/auth"
	"github.com/MrCruello/passkey-gateway/internal/store"
)

const (
	// prefix is reserved on every app's domain and never forwarded.
	prefix        = "/.passkey-gateway"
	cookiePrefix  = "__Host-pg_"
	sessionCookie = cookiePrefix + "session"
	statePrefix   = cookiePrefix + "state_"
	stateIDLen    = 8
	maxStates     = 5
	maxReturnPath = 1500
)

// --- URLs ---

// ParsePublicURL accepts https://host, or http://*.localhost[:port] for trials
// on one machine, where browsers allow passkeys without TLS.
func ParsePublicURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.ToLower(strings.TrimSpace(raw)))
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the public URL must look like https://app.example.com, without a path")
	}
	h := u.Hostname()
	local := h == "localhost" || strings.HasSuffix(h, ".localhost")
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, errors.New("the public URL must start with https://")
	}
	if u.Port() != "" && !local {
		return nil, errors.New("the public URL must not contain a port; Cloudflare serves it on the standard one")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil, errors.New("the public URL needs a hostname, not an IP address")
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return nil, errors.New("the hostname may contain only letters, digits, dots and hyphens; write international names in their xn-- form")
		}
	}
	return &url.URL{Scheme: u.Scheme, Host: canonicalHost(u.Host, u.Scheme)}, nil
}

func canonicalHost(host, scheme string) string {
	host = strings.ToLower(host)
	if scheme == "https" {
		return strings.TrimSuffix(host, ":443")
	}
	return strings.TrimSuffix(host, ":80")
}

// HostMatches reports whether a request is addressed to the public URL.
func HostMatches(r *http.Request, public *url.URL) bool {
	return canonicalHost(r.Host, public.Scheme) == public.Host
}

// Validate checks and normalizes an app against the other apps.
func Validate(a *store.App, others []store.App, authURL *url.URL, authPort int) error {
	if a.Name = strings.TrimSpace(a.Name); a.Name == "" || len(a.Name) > 100 {
		return errors.New("enter a name of up to 100 characters")
	}
	pub, err := ParsePublicURL(a.PublicURL)
	if err != nil {
		return err
	}
	a.PublicURL = pub.String()
	if pub.Hostname() == authURL.Hostname() {
		return errors.New("that hostname is already used for sign-in")
	}
	if a.Port < 1 || a.Port > 65535 {
		return errors.New("the gateway port must be between 1 and 65535")
	}
	if a.Port == authPort {
		return errors.New("that gateway port is already used for sign-in")
	}
	up, err := url.Parse(strings.TrimSpace(a.Upstream))
	if err != nil || (up.Scheme != "http" && up.Scheme != "https") || up.Hostname() == "" || up.User != nil ||
		strings.Trim(up.Path, "/") != "" || up.RawQuery != "" || up.Fragment != "" {
		return errors.New("the application address must look like http://127.0.0.1:3000, without a path")
	}
	a.Upstream = up.Scheme + "://" + up.Host
	upPort := 80
	if up.Scheme == "https" {
		upPort = 443
	}
	if p := up.Port(); p != "" {
		if upPort, err = strconv.Atoi(p); err != nil || upPort < 1 || upPort > 65535 {
			return errors.New("the application address has an invalid port")
		}
	}
	loop := errors.New("the application address points back at the gateway itself")
	local := isLocal(up.Hostname())
	if local && (upPort == a.Port || upPort == authPort) {
		return loop
	}
	for _, o := range others {
		if o.ID == a.ID {
			continue
		}
		op, err := url.Parse(o.PublicURL)
		if err == nil && op.Hostname() == pub.Hostname() {
			return fmt.Errorf("that public URL is already used by %s", o.Name)
		}
		if o.Port == a.Port {
			return fmt.Errorf("that gateway port is already used by %s", o.Name)
		}
		if local && o.Port == upPort {
			return loop
		}
	}
	return nil
}

func isLocal(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && (ip.Unmap().IsLoopback() || ip.IsUnspecified())
}

// --- manager ---

// Manager keeps the open ports in line with the apps in the store.
type Manager struct {
	st      *store.Store
	auth    *auth.Service
	authURL *url.URL
	bind    string
	log     *slog.Logger

	reconcile sync.Mutex // serializes Reconcile
	mu        sync.Mutex // guards the maps below
	running   map[int64]*listener
	errs      map[int64]string
	live      map[*live]struct{}
}

// live is one request in progress, including open WebSockets and streams.
type live struct {
	session, app int64
	cancel       context.CancelFunc
}

func NewManager(st *store.Store, as *auth.Service, authURL *url.URL, bind string, log *slog.Logger) *Manager {
	return &Manager{st: st, auth: as, authURL: authURL, bind: bind, log: log,
		running: map[int64]*listener{}, errs: map[int64]string{}, live: map[*live]struct{}{}}
}

// Reconcile starts, stops and restarts ports so they match the store. Apps
// that did not change are left alone. Ports that failed are tried again.
func (m *Manager) Reconcile() error {
	m.reconcile.Lock()
	defer m.reconcile.Unlock()
	apps, err := m.st.Apps()
	if err != nil {
		return err
	}
	want := map[int64]store.App{}
	for _, a := range apps {
		if a.Enabled {
			want[a.ID] = a
		}
	}
	m.mu.Lock()
	var stop []*listener
	for id, l := range m.running {
		if a, ok := want[id]; !ok || a != l.app {
			stop = append(stop, l)
			delete(m.running, id)
		}
	}
	for id := range m.errs {
		if _, ok := want[id]; !ok {
			delete(m.errs, id)
		}
	}
	m.mu.Unlock()
	// Stop first, so that two apps can swap ports.
	for _, l := range stop {
		l.close()
		m.log.Info("port closed", "app", l.app.Name, "port", l.app.Port)
	}
	for id, a := range want {
		m.mu.Lock()
		_, ok := m.running[id]
		old := m.errs[id]
		m.mu.Unlock()
		if ok {
			continue
		}
		l, err := m.open(a)
		m.mu.Lock()
		if err != nil {
			m.errs[id] = err.Error()
			if old != err.Error() {
				m.log.Error("cannot open port", "app", a.Name, "port", a.Port, "err", err)
			}
		} else {
			delete(m.errs, id)
			m.running[id] = l
			m.log.Info("port open", "app", a.Name, "port", a.Port, "public", a.PublicURL)
		}
		m.mu.Unlock()
	}
	return nil
}

// Status returns whether an app's port is open, and why not.
func (m *Manager) Status(id int64) (running bool, problem string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, running = m.running[id]
	return running, m.errs[id]
}

// Sweep ends open connections whose session is no longer valid, and keeps the
// sessions of those still in use from going idle.
func (m *Manager) Sweep() {
	m.mu.Lock()
	open := make([]*live, 0, len(m.live))
	for l := range m.live {
		open = append(open, l)
	}
	m.mu.Unlock()
	for _, l := range open {
		v, err := m.st.AppSessionByID(l.session, l.app)
		if errors.Is(err, store.ErrNotFound) {
			l.cancel()
		} else if err == nil {
			err = m.st.Touch(v)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			m.log.Error("session check failed", "err", err)
		}
	}
}

// Close stops every port.
func (m *Manager) Close() {
	m.reconcile.Lock()
	defer m.reconcile.Unlock()
	m.mu.Lock()
	all := m.running
	m.running = map[int64]*listener{}
	m.mu.Unlock()
	for _, l := range all {
		l.close()
	}
}

// --- one app ---

type listener struct {
	m      *Manager
	app    store.App
	public *url.URL
	proxy  *httputil.ReverseProxy
	srv    *http.Server
	tr     *http.Transport
	cancel context.CancelFunc
}

type userKey struct{}

func (m *Manager) open(a store.App) (*listener, error) {
	public, err := url.Parse(a.PublicURL)
	if err != nil {
		return nil, err
	}
	target, err := url.Parse(a.Upstream)
	if err != nil {
		return nil, err
	}
	l := &listener{m: m, app: a, public: public}
	l.tr = &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: a.InsecureTLS}, // opt-in per app, for self-signed local apps
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	l.proxy = &httputil.ReverseProxy{
		Transport:      l.tr,
		ErrorLog:       slog.NewLogLogger(m.log.Handler(), slog.LevelWarn),
		Rewrite:        func(pr *httputil.ProxyRequest) { l.rewrite(pr, target) },
		ModifyResponse: func(res *http.Response) error { l.cleanResponse(res, target); return nil },
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				return // the visitor left or was signed out
			}
			m.log.Warn("app did not answer", "app", a.Name, "err", err)
			page(w, http.StatusBadGateway, a.Name+" is not responding", "You are signed in, but the application behind this address could not be reached. Try again in a moment.", "", "")
		},
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(m.bind, strconv.Itoa(a.Port)))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.srv = &http.Server{
		Handler:           l,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(m.log.Handler(), slog.LevelDebug),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go l.srv.Serve(ln)
	return l, nil
}

func (l *listener) close() {
	l.cancel() // also ends WebSockets, which the server no longer tracks
	l.srv.Close()
	l.tr.CloseIdleConnections()
}

func (l *listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !HostMatches(r, l.public) {
		page(w, http.StatusMisdirectedRequest, "Wrong address",
			"This gateway port serves "+l.public.Host+", but the request was for "+r.Host+". Check the hostname and port in the tunnel configuration.", "", "")
		return
	}
	if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
		l.own(w, r)
		return
	}
	var v *store.Session
	if c, err := r.Cookie(sessionCookie); err == nil {
		v, err = l.m.st.AppSession(store.Hash(c.Value), l.app.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			l.m.log.Error("session lookup failed", "err", err)
			page(w, http.StatusInternalServerError, "Something went wrong", "The gateway could not check your session. Try again in a moment.", "", "")
			return
		}
	}
	if v == nil {
		l.signIn(w, r)
		return
	}
	if err := l.m.st.Touch(v); err != nil {
		l.m.log.Error("session update failed", "err", err)
	}
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), userKey{}, v))
	defer cancel()
	lv := &live{session: v.ID, app: l.app.ID, cancel: cancel}
	l.m.mu.Lock()
	l.m.live[lv] = struct{}{}
	l.m.mu.Unlock()
	defer func() {
		l.m.mu.Lock()
		delete(l.m.live, lv)
		l.m.mu.Unlock()
	}()
	l.proxy.ServeHTTP(w, r.WithContext(ctx))
}

// isNavigation tells a page visit, which can be redirected to sign in, from a
// background request, which cannot.
func isNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.Header.Get("Upgrade") != "" {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// signIn sends a visitor to the auth host. The state cookie ties the attempt to
// this browser and remembers the page they wanted.
func (l *listener) signIn(w http.ResponseWriter, r *http.Request) {
	if !isNavigation(r) {
		page(w, http.StatusUnauthorized, "Sign-in required", "Your session has ended. Open the page again to sign in.", "Sign in", l.app.PublicURL+"/")
		return
	}
	back := r.URL.RequestURI()
	if !strings.HasPrefix(back, "/") || len(back) > maxReturnPath {
		back = "/"
	}
	var pending []string
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, statePrefix) {
			pending = append(pending, c.Name)
		}
	}
	if len(pending) >= maxStates { // abandoned attempts would fill the header
		for _, name := range pending {
			http.SetCookie(w, cookie(name, "", -1))
		}
	}
	state, _ := store.NewToken()
	http.SetCookie(w, cookie(statePrefix+state[:stateIDLen], state+"."+base64.RawURLEncoding.EncodeToString([]byte(back)), 600))
	q := url.Values{"app": {strconv.FormatInt(l.app.ID, 10)}, "state": {state}}
	redirect(w, l.m.authURL.String()+"/authorize?"+q.Encode())
}

func redirect(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusFound)
}

// CallbackURL is where the auth host sends a browser after sign-in.
func CallbackURL(a store.App, code, state string) string {
	return a.PublicURL + prefix + "/callback?" + url.Values{"code": {code}, "state": {state}}.Encode()
}

// own serves the gateway's reserved paths on the app's domain.
func (l *listener) own(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && (r.URL.Path == prefix || r.URL.Path == prefix+"/"):
		redirect(w, l.m.authURL.String()+"/")
	case r.Method == http.MethodGet && r.URL.Path == prefix+"/callback":
		l.callback(w, r)
	default:
		page(w, http.StatusNotFound, "Not found", "There is nothing at this address.", "", "")
	}
}

func (l *listener) callback(w http.ResponseWriter, r *http.Request) {
	fail := func() {
		page(w, http.StatusBadRequest, "Sign-in could not be completed", "The attempt expired, was already used, or was started in another browser.", "Try again", l.app.PublicURL+"/")
	}
	q := r.URL.Query()
	state := q.Get("state")
	if len(state) < stateIDLen {
		fail()
		return
	}
	// The name is looked up by comparison, so odd characters in state are harmless.
	c, err := r.Cookie(statePrefix + state[:stateIDLen])
	if err != nil {
		fail()
		return
	}
	saved, encoded, _ := strings.Cut(c.Value, ".")
	back, err := base64.RawURLEncoding.DecodeString(encoded)
	if saved != state || err != nil {
		fail()
		return
	}
	http.SetCookie(w, cookie(c.Name, "", -1))
	parent, ok := l.m.auth.RedeemCode(q.Get("code"), l.app.ID, state)
	if !ok {
		fail()
		return
	}
	token, err := l.m.st.CreateAppSession(parent, l.app.ID, auth.ClientIP(r), r.UserAgent())
	if err != nil {
		l.m.log.Warn("app session not created", "app", l.app.Name, "err", err)
		fail()
		return
	}
	http.SetCookie(w, cookie(sessionCookie, token, int(store.MaxLifetime/time.Second)))
	// Joined to the app's own origin, so a path like //evil.example stays here.
	path := string(back)
	if !strings.HasPrefix(path, "/") {
		path = "/"
	}
	redirect(w, l.app.PublicURL+path)
}

// --- forwarding ---

// reserved lists headers only the gateway may set. Every character other than a
// letter or digit counts as "-", because some app servers treat them alike.
func reserved(name string) bool {
	n := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '-'
	}, strings.ToLower(name))
	return strings.HasPrefix(n, "x-gateway-") || strings.HasPrefix(n, "x-forwarded-") || n == "forwarded" || n == "x-real-ip"
}

func (l *listener) rewrite(pr *httputil.ProxyRequest, target *url.URL) {
	pr.SetURL(target)
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	if l.app.PassHost {
		pr.Out.Host = pr.In.Host
	}
	h := pr.Out.Header
	for name := range h {
		if reserved(name) {
			delete(h, name)
		}
	}
	// After any other upgrade the visitor would talk to the app directly, and
	// could send headers of their own.
	if !strings.EqualFold(h.Get("Upgrade"), "websocket") {
		h.Del("Upgrade")
		h.Del("Connection")
	}
	h.Del("Http2-Settings")
	stripCookies(h)
	ip := auth.ClientIP(pr.In)
	h.Set("X-Forwarded-For", ip)
	h.Set("X-Real-Ip", ip)
	h.Set("X-Forwarded-Proto", l.public.Scheme)
	h.Set("X-Forwarded-Host", l.public.Host)
	if v, ok := pr.In.Context().Value(userKey{}).(*store.Session); ok {
		h.Set("X-Gateway-User", url.PathEscape(v.UserName))
		h.Set("X-Gateway-User-Id", strconv.FormatInt(v.UserID, 10))
	}
}

// stripCookies removes the gateway's cookies and leaves the rest untouched.
func stripCookies(h http.Header) {
	var keep []string
	for _, line := range h["Cookie"] {
		for part := range strings.SplitSeq(line, ";") {
			part = strings.TrimSpace(part)
			if part != "" && !ownCookie(part) {
				keep = append(keep, part)
			}
		}
	}
	if len(keep) == 0 {
		h.Del("Cookie")
		return
	}
	h.Set("Cookie", strings.Join(keep, "; "))
}

func ownCookie(s string) bool {
	s = strings.TrimLeft(s, " \t=") // a cookie without a name looks the same when it comes back
	return len(s) >= len(cookiePrefix) && strings.EqualFold(s[:len(cookiePrefix)], cookiePrefix)
}

func (l *listener) cleanResponse(res *http.Response, target *url.URL) {
	h := res.Header
	// Cloudflare caches many file types by default and would then serve them
	// without asking the gateway. This header is read by Cloudflare only, so
	// the visitor's own browser cache keeps working.
	h.Del("CDN-Cache-Control")
	h.Set("Cloudflare-CDN-Cache-Control", "no-store")

	if set := h["Set-Cookie"]; len(set) > 0 {
		var keep []string
		for _, c := range set {
			if !ownCookie(strings.TrimSpace(c)) {
				keep = append(keep, c)
			}
		}
		if len(keep) == 0 {
			h.Del("Set-Cookie")
		} else {
			h["Set-Cookie"] = keep
		}
	}
	// Apps that ignore the forwarded host redirect to their internal address.
	if loc, err := url.Parse(h.Get("Location")); err == nil && loc.Scheme == target.Scheme && strings.EqualFold(loc.Host, target.Host) {
		loc.Scheme, loc.Host = l.public.Scheme, l.public.Host
		h.Set("Location", loc.String())
	}
}

// --- pages ---

var pageTmpl = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title>
<style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:light-dark(#f4f6f5,#121615);color:light-dark(#18211e,#e6ecea)}
main{max-width:26rem;padding:2rem}h1{font-size:1.4rem;margin:0 0 .5rem}p{margin:0 0 1.5rem}a{color:light-dark(#0b6b50,#6fd3b2);font-weight:600}</style></head>
<body><main><h1>{{.Title}}</h1><p>{{.Text}}</p>{{if .Link}}<a href="{{.URL}}">{{.Link}}</a>{{end}}</main></body></html>`))

func page(w http.ResponseWriter, status int, title, text, link, href string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	pageTmpl.Execute(w, map[string]string{"Title": title, "Text": text, "Link": link, "URL": href})
}
