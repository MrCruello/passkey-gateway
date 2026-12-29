// Package web serves the auth host: sign-in, enrollment, the app list and the
// administration pages.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/MrCruello/passkey-gateway/internal/auth"
	"github.com/MrCruello/passkey-gateway/internal/proxy"
	"github.com/MrCruello/passkey-gateway/internal/store"
)

//go:embed templates static
var files embed.FS

const (
	authCookie     = "__Host-pg_auth"
	ceremonyCookie = "__Host-pg_ceremony"
	auditPage      = 100
)

type Server struct {
	st      *store.Store
	auth    *auth.Service
	mgr     *proxy.Manager
	authURL *url.URL
	port    int
	log     *slog.Logger
	tmpl    map[string]*template.Template
	handler http.Handler
}

func New(st *store.Store, as *auth.Service, mgr *proxy.Manager, authURL *url.URL, port int, log *slog.Logger) (*Server, error) {
	s := &Server{st: st, auth: as, mgr: mgr, authURL: authURL, port: port, log: log, tmpl: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"time": func(unix int64) template.HTML {
			if unix == 0 {
				return "Never"
			}
			t := time.Unix(unix, 0).UTC()
			// Shown in the visitor's own time zone by app.js.
			return template.HTML(`<time datetime="` + t.Format(time.RFC3339) + `">` + t.Format("2006-01-02 15:04 UTC") + `</time>`)
		},
		"device": device,
		"host":   func(raw string) string { return strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://") },
	}
	pages, err := fs.Glob(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		name := strings.TrimSuffix(strings.TrimPrefix(p, "templates/"), ".html")
		if name == "layout" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(files, "templates/layout.html", p)
		if err != nil {
			return nil, err
		}
		s.tmpl[name] = t
	}

	mux := http.NewServeMux()
	static, _ := fs.Sub(files, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /enroll", func(w http.ResponseWriter, r *http.Request) {
		s.render(w, r, http.StatusOK, "enroll", view{Title: "Create your passkey"})
	})
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /api/login/begin", s.limited(s.loginBegin))
	mux.HandleFunc("POST /api/login/finish", s.limited(s.loginFinish))
	mux.HandleFunc("POST /api/enroll/begin", s.limited(s.enrollBegin))
	mux.HandleFunc("POST /api/enroll/finish", s.limited(s.enrollFinish))
	mux.HandleFunc("POST /api/reauth/begin", s.limited(s.api(s.reauthBegin)))
	mux.HandleFunc("POST /api/reauth/finish", s.limited(s.api(s.reauthFinish)))
	mux.HandleFunc("POST /api/passkey/begin", s.limited(s.api(s.addBegin)))
	mux.HandleFunc("POST /api/passkey/finish", s.limited(s.api(s.addFinish)))

	mux.HandleFunc("GET /{$}", s.user(s.home))
	mux.HandleFunc("POST /passkeys/{id}/delete", s.user(s.fresh(s.deleteOwnPasskey)))

	admin := func(pattern string, h userHandler) {
		if strings.HasPrefix(pattern, "POST ") {
			h = s.fresh(h)
		}
		mux.HandleFunc(pattern, s.user(s.admin(h)))
	}
	admin("GET /admin/{$}", func(w http.ResponseWriter, r *http.Request, _ *store.Session) {
		http.Redirect(w, r, "/admin/apps", http.StatusSeeOther)
	})
	admin("GET /admin/apps", s.apps)
	admin("GET /admin/apps/new", s.appNew)
	admin("POST /admin/apps/new", s.appSave)
	admin("GET /admin/apps/{id}", s.appEdit)
	admin("POST /admin/apps/{id}", s.appSave)
	admin("POST /admin/apps/{id}/delete", s.appDelete)
	admin("GET /admin/users", s.users)
	admin("POST /admin/users", s.userCreate)
	admin("GET /admin/users/{id}", s.userEdit)
	admin("POST /admin/users/{id}", s.userSave)
	admin("POST /admin/users/{id}/delete", s.userDelete)
	admin("POST /admin/users/{id}/invite", s.userInvite)
	admin("POST /admin/users/{id}/passkeys/{item}/delete", s.userPasskeyDelete)
	admin("POST /admin/users/{id}/sessions/{item}/delete", s.userSessionDelete)
	admin("GET /admin/audit", s.auditLog)
	admin("GET /admin/tunnel", s.tunnel)

	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Cross-origin request refused", http.StatusForbidden)
	}))
	s.handler = s.common(cop.Handler(mux))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

func (s *Server) common(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !proxy.HostMatches(r, s.authURL) {
			http.Error(w, "This gateway port serves "+s.authURL.Host+". Check the hostname and port in the tunnel configuration.", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-cache")
		} else {
			h.Set("Cache-Control", "no-store")
		}
		if s.authURL.Scheme == "https" {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		next.ServeHTTP(w, r)
	})
}

// --- helpers ---

type view struct {
	Title    string
	Nav      string // highlighted admin section
	Me       *store.Session
	FreshFor int // seconds until sensitive changes ask for the passkey again
	Notice   string
	Error    string
	D        any
}

// notices are the messages a redirect may show, by code, so that a crafted
// link cannot put its own text on the page.
var notices = map[string]string{
	"saved":     "Changes saved.",
	"deleted":   "Deleted.",
	"passkey":   "Passkey added.",
	"removed":   "Passkey removed. Other sessions of this user were signed out.",
	"signedout": "Session signed out.",
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, v view) {
	if v.Me != nil {
		left := time.Unix(v.Me.Verified, 0).Add(auth.FreshFor).Sub(s.st.Now())
		// Ask slightly early, so a form is not refused while being sent.
		v.FreshFor = max(0, int(left/time.Second)-10)
	}
	if v.Notice == "" {
		v.Notice = notices[r.URL.Query().Get("done")]
	}
	var b bytes.Buffer
	if err := s.tmpl[name].Execute(&b, v); err != nil {
		s.log.Error("page failed", "page", name, "err", err)
		http.Error(w, "Something went wrong", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	b.WriteTo(w)
}

func (s *Server) message(w http.ResponseWriter, r *http.Request, status int, me *store.Session, title, text string) {
	s.render(w, r, status, "message", view{Title: title, Me: me, D: text})
}

// fail shows an unexpected error without its details, or a 404.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, me *store.Session, err error) {
	if errors.Is(err, store.ErrNotFound) {
		s.message(w, r, http.StatusNotFound, me, "Not found", "It may have been deleted in the meantime.")
		return
	}
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	s.message(w, r, http.StatusInternalServerError, me, "Something went wrong", "The gateway log has the details.")
}

func (s *Server) audit(r *http.Request, event, actor, detail string) {
	if err := s.st.Audit(event, actor, auth.ClientIP(r), detail); err != nil {
		s.log.Error("audit entry not written", "event", event, "err", err)
	}
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (s *Server) session(r *http.Request) *store.Session {
	c, err := r.Cookie(authCookie)
	if err != nil {
		return nil
	}
	v, err := s.st.AuthSession(store.Hash(c.Value))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("session lookup failed", "err", err)
		}
		return nil
	}
	if err := s.st.Touch(v); err != nil {
		s.log.Error("session update failed", "err", err)
	}
	return v
}

type userHandler func(http.ResponseWriter, *http.Request, *store.Session)

func (s *Server) user(h userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := s.session(r)
		if v == nil {
			next := "/"
			if r.Method == http.MethodGet {
				next = r.URL.RequestURI()
			}
			http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusSeeOther)
			return
		}
		h(w, r, v)
	}
}

func (s *Server) admin(h userHandler) userHandler {
	return func(w http.ResponseWriter, r *http.Request, me *store.Session) {
		if !me.Admin {
			s.message(w, r, http.StatusForbidden, me, "Administrators only", "Your account cannot open this page.")
			return
		}
		h(w, r, me)
	}
}

func (s *Server) isFresh(v *store.Session) bool {
	return s.st.Now().Sub(time.Unix(v.Verified, 0)) < auth.FreshFor
}

// fresh requires a recent passkey use. app.js normally asks before sending, so
// this page is seen only if that did not happen.
func (s *Server) fresh(h userHandler) userHandler {
	return func(w http.ResponseWriter, r *http.Request, me *store.Session) {
		if !s.isFresh(me) {
			s.render(w, r, http.StatusForbidden, "confirm", view{Title: "Confirm it's you", Me: me})
			return
		}
		h(w, r, me)
	}
}

func pathID(r *http.Request, name string) int64 {
	id, _ := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id // 0 matches no row
}

func cleanName(raw string) (string, error) {
	n := strings.TrimSpace(raw)
	if n == "" || len([]rune(n)) > 64 || strings.ContainsFunc(n, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return "", errors.New("enter a name of up to 64 characters")
	}
	return n, nil
}

func cleanLabel(raw, agent string) string {
	if n, err := cleanName(raw); err == nil {
		return n
	}
	return device(agent)
}

func device(agent string) string {
	for _, d := range [][2]string{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"}, {"Macintosh", "Mac"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"}} {
		if strings.Contains(agent, d[0]) {
			return d[1]
		}
	}
	return "Unknown device"
}

func sentence(err error) string {
	m := err.Error()
	return strings.ToUpper(m[:1]) + m[1:] + "."
}

// --- JSON API used by app.js ---

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, text string) {
	reply(w, status, map[string]string{"error": text})
}

func (s *Server) limited(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.auth.Allow(auth.ClientIP(r)) {
			w.Header().Set("Retry-After", "10")
			refuse(w, http.StatusTooManyRequests, "Too many attempts. Wait a few seconds and try again.")
			return
		}
		h(w, r)
	}
}

func (s *Server) api(h userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := s.session(r)
		if v == nil {
			refuse(w, http.StatusUnauthorized, "Your session has ended. Reload the page to sign in.")
			return
		}
		h(w, r, v)
	}
}

func (s *Server) begun(w http.ResponseWriter, opts any, id string, err error) {
	if err != nil {
		if errors.Is(err, auth.ErrBusy) {
			refuse(w, http.StatusServiceUnavailable, sentence(err))
			return
		}
		s.log.Error("passkey request failed", "err", err)
		refuse(w, http.StatusInternalServerError, "Something went wrong. Try again.")
		return
	}
	setCookie(w, ceremonyCookie, id, 300)
	reply(w, http.StatusOK, opts)
}

func ceremonyID(w http.ResponseWriter, r *http.Request) string {
	setCookie(w, ceremonyCookie, "", -1)
	if c, err := r.Cookie(ceremonyCookie); err == nil {
		return c.Value
	}
	return ""
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	opts, id, err := s.auth.BeginLogin()
	s.begun(w, opts, id, err)
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	u, err := s.auth.FinishLogin(ceremonyID(w, r), r)
	if err != nil {
		name := ""
		if u != nil {
			name = u.Name
		}
		s.log.Warn("sign-in failed", "ip", auth.ClientIP(r), "err", err)
		s.audit(r, "sign-in failed", name, err.Error())
		if errors.Is(err, auth.ErrExpired) {
			refuse(w, http.StatusBadRequest, sentence(err))
			return
		}
		refuse(w, http.StatusForbidden, "That passkey was not accepted. If it was removed, ask an administrator for a new enrollment link.")
		return
	}
	s.startSession(w, r, u, "signed in")
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User, event string) {
	if old := s.session(r); old != nil {
		s.st.DeleteSession(old.UserID, old.ID)
		s.mgr.Sweep()
	}
	token, err := s.st.CreateSession(u.ID, auth.ClientIP(r), r.UserAgent())
	if err != nil {
		s.log.Error("session not created", "err", err)
		refuse(w, http.StatusInternalServerError, "Something went wrong. Try again.")
		return
	}
	s.audit(r, event, u.Name, device(r.UserAgent()))
	setCookie(w, authCookie, token, int(store.MaxLifetime/time.Second))
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) enrollBegin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Token string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		refuse(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	opts, id, err := s.auth.BeginEnroll(in.Token)
	if errors.Is(err, store.ErrNotFound) {
		refuse(w, http.StatusForbidden, "This link has expired or was already used. Ask an administrator for a new one.")
		return
	}
	s.begun(w, opts, id, err)
}

func (s *Server) enrollFinish(w http.ResponseWriter, r *http.Request) {
	u, err := s.auth.FinishEnroll(ceremonyID(w, r), cleanLabel(r.URL.Query().Get("label"), r.UserAgent()), r)
	if err != nil {
		s.registrationFailed(w, err)
		return
	}
	s.startSession(w, r, u, "enrolled passkey")
}

func (s *Server) registrationFailed(w http.ResponseWriter, err error) {
	s.log.Warn("passkey registration failed", "err", err)
	text := "The passkey could not be saved. Try again."
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrExpired) {
		text = "This attempt expired or the link was already used. Start again."
	}
	refuse(w, http.StatusBadRequest, text)
}

func (s *Server) reauthBegin(w http.ResponseWriter, r *http.Request, me *store.Session) {
	opts, id, err := s.auth.BeginReauth(me.UserID)
	s.begun(w, opts, id, err)
}

func (s *Server) reauthFinish(w http.ResponseWriter, r *http.Request, me *store.Session) {
	if err := s.auth.FinishReauth(ceremonyID(w, r), me, r); err != nil {
		s.audit(r, "confirmation failed", me.UserName, err.Error())
		refuse(w, http.StatusForbidden, "That passkey was not accepted. Use one that belongs to "+me.UserName+".")
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

const needFresh = "Confirm with your passkey first."

func (s *Server) addBegin(w http.ResponseWriter, r *http.Request, me *store.Session) {
	if !s.isFresh(me) {
		refuse(w, http.StatusForbidden, needFresh)
		return
	}
	opts, id, err := s.auth.BeginAdd(me.UserID)
	s.begun(w, opts, id, err)
}

func (s *Server) addFinish(w http.ResponseWriter, r *http.Request, me *store.Session) {
	label := cleanLabel(r.URL.Query().Get("label"), r.UserAgent())
	if err := s.auth.FinishAdd(ceremonyID(w, r), label, me.UserID, r); err != nil {
		s.registrationFailed(w, err)
		return
	}
	s.audit(r, "added passkey", me.UserName, label)
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- sign-in and app list ---

// localPath accepts only paths on this host.
func localPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, `\`) {
		return "/"
	}
	return raw
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	next := localPath(r.URL.Query().Get("next"))
	if s.session(r) != nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.loginPage(w, r, next, "")
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request, next, app string) {
	s.render(w, r, http.StatusOK, "login", view{Title: "Sign in", D: map[string]string{"Next": next, "App": app}})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if v := s.session(r); v != nil {
		if err := s.st.DeleteSession(v.UserID, v.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, v, err)
			return
		}
		s.mgr.Sweep()
		s.audit(r, "signed out", v.UserName, "")
	}
	setCookie(w, authCookie, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

var stateShape = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// authorize is where an app's port sends visitors who have no session there.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, _ := strconv.ParseInt(q.Get("app"), 10, 64)
	state := q.Get("state")
	me := s.session(r)
	app, err := s.st.App(id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, me, err)
		return
	}
	if err != nil || !app.Enabled || !stateShape.MatchString(state) {
		s.message(w, r, http.StatusBadRequest, me, "This sign-in link is not valid", "Open the application's own address and try again.")
		return
	}
	if me == nil {
		s.loginPage(w, r, r.URL.RequestURI(), app.Name)
		return
	}
	allowed, err := s.st.UserAccess(me.UserID)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	if !allowed[app.ID] {
		s.audit(r, "access denied", me.UserName, app.Name)
		s.message(w, r, http.StatusForbidden, me, "You don't have access to "+app.Name, "You are signed in as "+me.UserName+". Ask an administrator to give you access.")
		return
	}
	code, err := s.auth.IssueCode(auth.Grant{SessionID: me.ID, AppID: app.ID, State: state})
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.audit(r, "opened app", me.UserName, app.Name)
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, proxy.CallbackURL(app, code, state), http.StatusSeeOther)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, me *store.Session) {
	s.homePage(w, r, me, http.StatusOK, "")
}

func (s *Server) homePage(w http.ResponseWriter, r *http.Request, me *store.Session, status int, problem string) {
	apps, err := s.st.AppsFor(me.UserID)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	u, err := s.st.User(me.UserID)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.render(w, r, status, "home", view{Title: "Your applications", Nav: "home", Me: me, Error: problem,
		D: map[string]any{"Apps": apps, "Passkeys": u.Passkeys}})
}

func (s *Server) deleteOwnPasskey(w http.ResponseWriter, r *http.Request, me *store.Session) {
	u, err := s.st.User(me.UserID)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	if len(u.Passkeys) < 2 {
		s.homePage(w, r, me, http.StatusConflict, "This is your only passkey. Add another one before you remove it.")
		return
	}
	if err := s.st.DeletePasskey(me.UserID, pathID(r, "id"), me.ID); err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.mgr.Sweep()
	s.audit(r, "removed passkey", me.UserName, "")
	http.Redirect(w, r, "/?done=removed", http.StatusSeeOther)
}

// --- admin: apps ---

type appRow struct {
	store.App
	Running bool
	Problem string
}

func (s *Server) apps(w http.ResponseWriter, r *http.Request, me *store.Session) {
	apps, err := s.st.Apps()
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	rows := make([]appRow, len(apps))
	for i, a := range apps {
		rows[i].App = a
		rows[i].Running, rows[i].Problem = s.mgr.Status(a.ID)
	}
	s.render(w, r, http.StatusOK, "apps", view{Title: "Applications", Nav: "apps", Me: me, D: rows})
}

type choice struct {
	ID      int64
	Name    string
	Checked bool
}

func (s *Server) appForm(w http.ResponseWriter, r *http.Request, me *store.Session, status int, a appRow, allowed map[int64]bool, problem string) {
	users, err := s.st.Users()
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	var list []choice
	for _, u := range users {
		list = append(list, choice{u.ID, u.Name, allowed[u.ID]})
	}
	title := "Add application"
	if a.ID != 0 {
		title = "Edit application"
	}
	s.render(w, r, status, "app", view{Title: title, Nav: "apps", Me: me, Error: problem, D: map[string]any{"App": a, "Users": list}})
}

func (s *Server) appNew(w http.ResponseWriter, r *http.Request, me *store.Session) {
	apps, err := s.st.Apps()
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	port := s.port
	for _, a := range apps {
		port = max(port, a.Port)
	}
	a := store.App{Port: min(port+1, 65535), Enabled: true, PassHost: true}
	s.appForm(w, r, me, http.StatusOK, appRow{App: a}, map[int64]bool{me.UserID: true}, "")
}

func (s *Server) appEdit(w http.ResponseWriter, r *http.Request, me *store.Session) {
	a, err := s.st.App(pathID(r, "id"))
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	allowed, err := s.st.AppAccess(a.ID)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	row := appRow{App: a}
	row.Running, row.Problem = s.mgr.Status(a.ID)
	s.appForm(w, r, me, http.StatusOK, row, allowed, "")
}

func formIDs(r *http.Request, field string) (ids []int64, set map[int64]bool) {
	set = map[int64]bool{}
	for _, raw := range r.PostForm[field] {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
			ids = append(ids, id)
			set[id] = true
		}
	}
	return ids, set
}

// apply makes a saved change effective at once.
func (s *Server) apply() {
	if err := s.mgr.Reconcile(); err != nil {
		s.log.Error("ports not updated", "err", err)
	}
	s.mgr.Sweep()
}

func (s *Server) appSave(w http.ResponseWriter, r *http.Request, me *store.Session) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusBadRequest, me, "Invalid request", "The form could not be read.")
		return
	}
	id := pathID(r, "id")
	if id != 0 {
		if _, err := s.st.App(id); err != nil {
			s.fail(w, r, me, err)
			return
		}
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("port")))
	a := store.App{
		ID: id, Name: r.PostForm.Get("name"), PublicURL: r.PostForm.Get("public_url"), Port: port, Upstream: r.PostForm.Get("upstream"),
		Enabled: r.PostForm.Has("enabled"), PassHost: r.PostForm.Has("pass_host"), InsecureTLS: r.PostForm.Has("insecure_tls"),
	}
	ids, allowed := formIDs(r, "user")
	others, err := s.st.Apps()
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	if err := proxy.Validate(&a, others, s.authURL, s.port); err != nil {
		s.appForm(w, r, me, http.StatusUnprocessableEntity, appRow{App: a}, allowed, sentence(err))
		return
	}
	if err := s.st.SaveApp(&a, ids); err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.appForm(w, r, me, http.StatusConflict, appRow{App: a}, allowed, "Another application already uses that public URL or port.")
			return
		}
		s.fail(w, r, me, err)
		return
	}
	event := "changed app"
	if id == 0 {
		event = "added app"
	}
	s.audit(r, event, me.UserName, fmt.Sprintf("%s: %s, port %d, %s, users allowed: %d", a.Name, a.PublicURL, a.Port, a.Upstream, len(ids)))
	s.apply()
	http.Redirect(w, r, "/admin/apps?done=saved", http.StatusSeeOther)
}

func (s *Server) appDelete(w http.ResponseWriter, r *http.Request, me *store.Session) {
	a, err := s.st.App(pathID(r, "id"))
	if err == nil {
		err = s.st.DeleteApp(a.ID)
	}
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.audit(r, "deleted app", me.UserName, a.Name)
	s.apply()
	http.Redirect(w, r, "/admin/apps?done=deleted", http.StatusSeeOther)
}

// --- admin: users ---

func (s *Server) users(w http.ResponseWriter, r *http.Request, me *store.Session) {
	s.usersPage(w, r, me, http.StatusOK, "", "")
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, me *store.Session, status int, name, problem string) {
	users, err := s.st.Users()
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.render(w, r, status, "users", view{Title: "Users", Nav: "users", Me: me, Error: problem, D: map[string]any{"Users": users, "Name": name}})
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request, me *store.Session) {
	raw := r.PostFormValue("name")
	name, err := cleanName(raw)
	if err != nil {
		s.usersPage(w, r, me, http.StatusUnprocessableEntity, raw, sentence(err))
		return
	}
	admin := r.PostFormValue("admin") != ""
	id, err := s.st.CreateUser(name, admin)
	if errors.Is(err, store.ErrConflict) {
		s.usersPage(w, r, me, http.StatusConflict, raw, "A user with that name already exists.")
		return
	}
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	detail := name
	if admin {
		detail += " (administrator)"
	}
	s.audit(r, "added user", me.UserName, detail)
	s.invite(w, r, me, id)
}

func (s *Server) userInvite(w http.ResponseWriter, r *http.Request, me *store.Session) {
	s.invite(w, r, me, pathID(r, "id"))
}

// EnrollURL keeps the token in the fragment, which browsers never send to a
// server, so it does not end up in Cloudflare or proxy logs.
func EnrollURL(authURL, token string) string { return authURL + "/enroll#" + token }

func (s *Server) invite(w http.ResponseWriter, r *http.Request, me *store.Session, id int64) {
	u, err := s.st.User(id)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	if u.Disabled {
		s.userPage(w, r, me, http.StatusConflict, u, "Turn the account back on before creating an enrollment link.")
		return
	}
	token, err := s.st.CreateInvite(id)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.audit(r, "created enrollment link", me.UserName, u.Name)
	s.render(w, r, http.StatusOK, "invite", view{Title: "Enrollment link for " + u.Name, Nav: "users", Me: me,
		D: map[string]any{"User": u, "URL": EnrollURL(s.authURL.String(), token)}})
}

func (s *Server) userPage(w http.ResponseWriter, r *http.Request, me *store.Session, status int, u *store.User, problem string) {
	apps, err := s.st.Apps()
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	allowed, err := s.st.UserAccess(u.ID)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	sessions, err := s.st.UserSessions(u.ID)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	var list []choice
	for _, a := range apps {
		list = append(list, choice{a.ID, a.Name, allowed[a.ID]})
	}
	s.render(w, r, status, "user", view{Title: u.Name, Nav: "users", Me: me, Error: problem,
		D: map[string]any{"User": u, "Apps": list, "Sessions": sessions}})
}

func (s *Server) userEdit(w http.ResponseWriter, r *http.Request, me *store.Session) {
	u, err := s.st.User(pathID(r, "id"))
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.userPage(w, r, me, http.StatusOK, u, "")
}

const lastAdmin = "This is the last administrator who can sign in. Give someone else the administrator role first."

func (s *Server) userSave(w http.ResponseWriter, r *http.Request, me *store.Session) {
	u, err := s.st.User(pathID(r, "id"))
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusBadRequest, me, "Invalid request", "The form could not be read.")
		return
	}
	name, err := cleanName(r.PostForm.Get("name"))
	if err != nil {
		s.userPage(w, r, me, http.StatusUnprocessableEntity, u, sentence(err))
		return
	}
	admin, disabled := r.PostForm.Has("admin"), !r.PostForm.Has("enabled")
	err = s.st.UpdateUser(u.ID, name, admin, disabled)
	if err == nil {
		ids, _ := formIDs(r, "app")
		err = s.st.SetUserAccess(u.ID, ids)
	}
	switch {
	case errors.Is(err, store.ErrLastAdmin):
		s.userPage(w, r, me, http.StatusConflict, u, lastAdmin)
		return
	case errors.Is(err, store.ErrConflict):
		s.userPage(w, r, me, http.StatusConflict, u, "A user with that name already exists.")
		return
	case err != nil:
		s.fail(w, r, me, err)
		return
	}
	s.mgr.Sweep()
	s.audit(r, "changed user", me.UserName, fmt.Sprintf("%s: administrator=%t, enabled=%t, apps allowed: %d", name, admin, !disabled, len(r.PostForm["app"])))
	http.Redirect(w, r, fmt.Sprintf("/admin/users/%d?done=saved", u.ID), http.StatusSeeOther)
}

// userAction runs a change on one user and returns to a page.
func (s *Server) userAction(w http.ResponseWriter, r *http.Request, me *store.Session, event, back string, do func(*store.User) error) {
	u, err := s.st.User(pathID(r, "id"))
	if err == nil {
		err = do(u)
	}
	if errors.Is(err, store.ErrLastAdmin) {
		s.userPage(w, r, me, http.StatusConflict, u, lastAdmin)
		return
	}
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.mgr.Sweep()
	s.audit(r, event, me.UserName, u.Name)
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (s *Server) userDelete(w http.ResponseWriter, r *http.Request, me *store.Session) {
	s.userAction(w, r, me, "deleted user", "/admin/users?done=deleted", func(u *store.User) error { return s.st.DeleteUser(u.ID) })
}

func (s *Server) userPasskeyDelete(w http.ResponseWriter, r *http.Request, me *store.Session) {
	s.userAction(w, r, me, "removed passkey of user", fmt.Sprintf("/admin/users/%d?done=removed", pathID(r, "id")),
		func(u *store.User) error { return s.st.DeletePasskey(u.ID, pathID(r, "item"), me.ID) })
}

func (s *Server) userSessionDelete(w http.ResponseWriter, r *http.Request, me *store.Session) {
	s.userAction(w, r, me, "ended session of user", fmt.Sprintf("/admin/users/%d?done=signedout", pathID(r, "id")),
		func(u *store.User) error { return s.st.DeleteSession(u.ID, pathID(r, "item")) })
}

// --- admin: audit log and tunnel ---

func (s *Server) auditLog(w http.ResponseWriter, r *http.Request, me *store.Session) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	entries, err := s.st.AuditLog(max(before, 0), auditPage+1)
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	var older int64
	if len(entries) > auditPage {
		entries = entries[:auditPage]
		older = entries[auditPage-1].ID
	}
	s.render(w, r, http.StatusOK, "audit", view{Title: "Audit log", Nav: "audit", Me: me, D: map[string]any{"Entries": entries, "Older": older}})
}

// Ingress returns the cloudflared rules for the sign-in host and all apps.
func Ingress(authURL *url.URL, port int, apps []store.App) string {
	var b strings.Builder
	b.WriteString("ingress:\n")
	rule := func(host string, port int) {
		fmt.Fprintf(&b, "  - hostname: %s\n    service: http://127.0.0.1:%d\n", host, port)
	}
	rule(authURL.Hostname(), port)
	for _, a := range apps {
		if u, err := url.Parse(a.PublicURL); err == nil && a.Enabled {
			rule(u.Hostname(), a.Port)
		}
	}
	b.WriteString("  - service: http_status:404\n")
	return b.String()
}

func (s *Server) tunnel(w http.ResponseWriter, r *http.Request, me *store.Session) {
	apps, err := s.st.Apps()
	if err != nil {
		s.fail(w, r, me, err)
		return
	}
	s.render(w, r, http.StatusOK, "tunnel", view{Title: "Cloudflare Tunnel", Nav: "tunnel", Me: me,
		D: map[string]any{"YAML": Ingress(s.authURL, s.port, apps), "Host": s.authURL.Hostname(), "Port": s.port, "Apps": apps}})
}
