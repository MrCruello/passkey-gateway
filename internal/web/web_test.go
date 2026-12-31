package web

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/MrCruello/passkey-gateway/internal/auth"
	"github.com/MrCruello/passkey-gateway/internal/proxy"
	"github.com/MrCruello/passkey-gateway/internal/store"
)

const (
	appCookie = "__Host-pg_session"
	authHost  = "auth.test"
)

type env struct {
	t     *testing.T
	st    *store.Store
	mgr   *proxy.Manager
	srv   *Server
	up    *httptest.Server
	last  atomic.Pointer[http.Request] // last request the app received
	skew  atomic.Int64                 // moves the gateway's clock
	admin int64
	user  int64
	app   store.App
	other store.App
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t}
	e.st = must(store.Open(filepath.Join(t.TempDir(), "gateway.db")))
	e.st.Now = func() time.Time { return time.Now().Add(time.Duration(e.skew.Load())) }
	t.Cleanup(func() { e.st.Close() })

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			kind, data, err := c.Read(context.Background())
			if err != nil || c.Write(context.Background(), kind, data) != nil {
				return
			}
		}
	})
	mux.HandleFunc("/internal", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", e.app.Upstream+"/next?a=1")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		e.last.Store(r.Clone(context.Background()))
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("CDN-Cache-Control", "max-age=3600")
		w.Header().Add("Set-Cookie", "mine=1")
		w.Header().Add("Set-Cookie", appCookie+"=evil; Path=/; Secure")
		io.WriteString(w, "hello")
	})
	e.up = httptest.NewServer(mux)
	t.Cleanup(e.up.Close)

	authURL := must(url.Parse("https://" + authHost))
	log := slog.New(slog.DiscardHandler)
	as := must(auth.New(e.st, authURL))
	e.mgr = proxy.NewManager(e.st, as, authURL, "127.0.0.1", log)
	t.Cleanup(e.mgr.Close)
	e.srv = must(New(e.st, as, e.mgr, authURL, 7000, log))

	e.admin = must(e.st.CreateUser("Zoé Admin", true))
	e.user = must(e.st.CreateUser("bob", false))
	for i, id := range []int64{e.admin, e.user} {
		if err := e.st.AddPasskey(id, "key", &webauthn.Credential{ID: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	e.app = store.App{Name: "One", PublicURL: "https://one.test", Port: freePort(t), Upstream: e.up.URL, Enabled: true, PassHost: true}
	e.other = store.App{Name: "Two", PublicURL: "https://two.example", Port: freePort(t), Upstream: e.up.URL, Enabled: true}
	for _, a := range []*store.App{&e.app, &e.other} {
		if err := e.st.SaveApp(a, []int64{e.admin}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.mgr.Reconcile(); err != nil {
		t.Fatal(err)
	}
	return e
}

type header map[string]string

var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// visit sends a request to an app's gateway port, as cloudflared would.
func (e *env) visit(a store.App, path string, h header) *http.Response {
	e.t.Helper()
	req := must(http.NewRequest("GET", "http://127.0.0.1:"+strconv.Itoa(a.Port)+path, nil))
	req.Host = strings.TrimPrefix(a.PublicURL, "https://")
	for k, v := range h {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header[k] = []string{v}
	}
	res, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

// call sends a request to the auth host.
func (e *env) call(method, path, session string, form url.Values, h header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+authHost+path, strings.NewReader(form.Encode()))
	r.RemoteAddr = "127.0.0.1:5000"
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if session != "" {
		r.AddCookie(&http.Cookie{Name: authCookie, Value: session})
	}
	for k, v := range h {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	return w
}

func (e *env) login(user int64) string { return must(e.st.CreateSession(user, "203.0.113.9", "test")) }

func cookieFrom(res *http.Response, prefix string) *http.Cookie {
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, prefix) && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

var navigate = header{"Sec-Fetch-Mode": "navigate"}

// handoff starts at an app and stops with the callback path and state cookie.
func (e *env) handoff(a store.App, path, session string) (callback string, state *http.Cookie) {
	e.t.Helper()
	res := e.visit(a, path, navigate)
	if res.StatusCode != http.StatusFound {
		e.t.Fatalf("visit: %d", res.StatusCode)
	}
	state = cookieFrom(res, "__Host-pg_state_")
	to := must(res.Location())
	if to.Host != authHost || state == nil {
		e.t.Fatalf("bad sign-in redirect %s, cookie %v", to, state)
	}
	w := e.call("GET", to.RequestURI(), session, nil, nil)
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("authorize: %d %s", w.Code, w.Body)
	}
	cb := must(url.Parse(w.Header().Get("Location")))
	if cb.Scheme+"://"+cb.Host != a.PublicURL {
		e.t.Fatalf("callback goes to %s", cb)
	}
	return cb.RequestURI(), state
}

// open signs a user in to an app and returns the app's Cookie header.
func (e *env) open(a store.App, session string) string {
	e.t.Helper()
	cb, state := e.handoff(a, "/", session)
	res := e.visit(a, cb, header{"Cookie": state.Name + "=" + state.Value})
	c := cookieFrom(res, appCookie)
	if res.StatusCode != http.StatusFound || c == nil {
		e.t.Fatalf("callback: %d", res.StatusCode)
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		e.t.Fatalf("weak session cookie: %v", c)
	}
	return c.Name + "=" + c.Value
}

func (e *env) status(a store.App, cookie string) int {
	return e.visit(a, "/", header{"Cookie": cookie}).StatusCode
}

func TestHandoff(t *testing.T) {
	e := newEnv(t)
	s := e.login(e.admin)

	t.Run("returns to the page", func(t *testing.T) {
		for _, path := range []string{"/a%2Fb?x=1&y=%20z", "//evil.example/x", "/"} {
			cb, st := e.handoff(e.app, path, s)
			res := e.visit(e.app, cb, header{"Cookie": st.Name + "=" + st.Value})
			if got := res.Header.Get("Location"); got != "https://one.test"+path {
				t.Errorf("%s: returned to %s", path, got)
			}
		}
	})
	t.Run("forged return path stays on the app", func(t *testing.T) {
		cb, st := e.handoff(e.app, "/", s)
		id, _, _ := strings.Cut(st.Value, ".")
		res := e.visit(e.app, cb, header{"Cookie": st.Name + "=" + id + ".LmV2aWwuZXhhbXBsZQ"}) // ".evil.example"
		if got := res.Header.Get("Location"); got != "https://one.test/" {
			t.Errorf("returned to %s", got)
		}
	})
	t.Run("code works once", func(t *testing.T) {
		cb, st := e.handoff(e.app, "/", s)
		h := header{"Cookie": st.Name + "=" + st.Value}
		if c := e.visit(e.app, cb, h).StatusCode; c != http.StatusFound {
			t.Fatalf("first use: %d", c)
		}
		if c := e.visit(e.app, cb, h).StatusCode; c != http.StatusBadRequest {
			t.Errorf("replay: %d", c)
		}
	})
	t.Run("code needs the browser that started", func(t *testing.T) {
		cb, _ := e.handoff(e.app, "/", s)
		_, st := e.handoff(e.app, "/", s)
		for _, h := range []header{nil, {"Cookie": st.Name + "=" + st.Value}} {
			if c := e.visit(e.app, cb, h).StatusCode; c != http.StatusBadRequest {
				t.Errorf("other browser: %d", c)
			}
		}
	})
	t.Run("stolen code does not fit another attempt", func(t *testing.T) {
		stolen, _ := e.handoff(e.app, "/", s)
		mine, st := e.handoff(e.app, "/", s)
		q := must(url.Parse(mine)).Query()
		q.Set("code", must(url.Parse(stolen)).Query().Get("code"))
		res := e.visit(e.app, "/.passkey-gateway/callback?"+q.Encode(), header{"Cookie": st.Name + "=" + st.Value})
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("mixed attempt: %d", res.StatusCode)
		}
	})
	t.Run("code is for one app", func(t *testing.T) {
		cb, st := e.handoff(e.app, "/", s)
		if c := e.visit(e.other, cb, header{"Cookie": st.Name + "=" + st.Value}).StatusCode; c != http.StatusBadRequest {
			t.Errorf("other app: %d", c)
		}
	})
	t.Run("code expires", func(t *testing.T) {
		cb, st := e.handoff(e.app, "/", s)
		e.skew.Store(int64(61 * time.Second))
		defer e.skew.Store(0)
		if c := e.visit(e.app, cb, header{"Cookie": st.Name + "=" + st.Value}).StatusCode; c != http.StatusBadRequest {
			t.Errorf("expired: %d", c)
		}
	})
	t.Run("session is for one app", func(t *testing.T) {
		if c := e.status(e.other, e.open(e.app, s)); c != http.StatusUnauthorized {
			t.Errorf("other app: %d", c)
		}
	})
}

func TestVisitorsWithoutSession(t *testing.T) {
	e := newEnv(t)
	for name, h := range map[string]header{
		"fetch":     {"Sec-Fetch-Mode": "cors", "Accept": "text/html"},
		"api":       {"Accept": "application/json"},
		"websocket": {"Sec-Fetch-Mode": "websocket", "Connection": "Upgrade", "Upgrade": "websocket"},
		"bad token": {"Cookie": appCookie + "=nonsense"},
	} {
		if c := e.visit(e.app, "/", h).StatusCode; c != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, c)
		}
	}
	if c := e.visit(e.app, "/", header{"Host": "two.example"}).StatusCode; c != http.StatusMisdirectedRequest {
		t.Errorf("wrong host: %d", c)
	}
	if c := e.visit(e.app, "/", header{"Host": "ONE.test:443", "Sec-Fetch-Mode": "navigate"}).StatusCode; c != http.StatusFound {
		t.Errorf("same host written differently: %d", c)
	}
	if e.last.Load() != nil {
		t.Error("the app received a request without a session")
	}
	// Without access, sign-in succeeds but the app stays closed.
	to := must(e.visit(e.app, "/", navigate).Location())
	if w := e.call("GET", to.RequestURI(), e.login(e.user), nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("no access: %d", w.Code)
	}
}

func TestForwarding(t *testing.T) {
	e := newEnv(t)
	cookie := e.open(e.app, e.login(e.admin))
	res := e.visit(e.app, "/x?a=1;b=2", header{
		"Cookie":            "theme=dark; " + cookie + "; lang=fr",
		"X-Gateway-User":    "root",
		"X_Gateway_User":    "root",
		"X-Gateway-User-Id": "1000",
		"X-Forwarded-For":   "6.6.6.6",
		"X_Forwarded_For":   "6.6.6.6",
		"X-Forwarded-Proto": "http",
		"Forwarded":         "for=6.6.6.6",
		"X-Real-Ip":         "6.6.6.6",
		"Connection":        "X-Gateway-User",
		"Cf-Connecting-Ip":  "203.0.113.7",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	got := e.last.Load()
	for k, want := range map[string]string{
		"X-Gateway-User":    "Zo%C3%A9%20Admin",
		"X-Gateway-User-Id": strconv.FormatInt(e.admin, 10),
		"X-Forwarded-For":   "203.0.113.7",
		"X-Real-Ip":         "203.0.113.7",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "one.test",
		"Cookie":            "theme=dark; lang=fr",
	} {
		if v := got.Header[k]; len(v) != 1 || v[0] != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	for k, v := range got.Header {
		if strings.Contains(k, "_") || k == "Forwarded" || strings.Contains(strings.Join(v, ""), "6.6.6.6") {
			t.Errorf("client header reached the app: %s=%v", k, v)
		}
	}
	if got.Host != "one.test" || got.URL.RawQuery != "a=1;b=2" {
		t.Errorf("host %q, query %q", got.Host, got.URL.RawQuery)
	}
	if v := res.Header.Get("Cloudflare-CDN-Cache-Control"); v != "no-store" {
		t.Errorf("Cloudflare may cache a protected response: %q", v)
	}
	if v := res.Header.Get("CDN-Cache-Control"); v != "" {
		t.Errorf("CDN-Cache-Control = %q", v)
	}
	if v := res.Header.Values("Set-Cookie"); len(v) != 1 || v[0] != "mine=1" {
		t.Errorf("Set-Cookie = %q", v)
	}
	if v := e.visit(e.app, "/internal", header{"Cookie": cookie}).Header.Get("Location"); v != "https://one.test/next?a=1" {
		t.Errorf("internal redirect became %q", v)
	}
	if c := e.visit(e.app, "/.passkey-gateway/x", header{"Cookie": cookie}).StatusCode; c != http.StatusNotFound {
		t.Errorf("reserved path: %d", c)
	}
}

func TestAppDown(t *testing.T) {
	e := newEnv(t)
	cookie := e.open(e.app, e.login(e.admin))
	e.up.Close()
	if c := e.status(e.app, cookie); c != http.StatusBadGateway {
		t.Errorf("status %d", c)
	}
}

func TestRevocation(t *testing.T) {
	for name, revoke := range map[string]func(*env, string) error{
		"access removed":  func(e *env, _ string) error { return e.st.SaveUser(e.user, "bob", false, false, nil) },
		"user disabled":   func(e *env, _ string) error { return e.st.UpdateUser(e.user, "bob", false, true) },
		"user deleted":    func(e *env, _ string) error { return e.st.DeleteUser(e.user) },
		"passkey removed": func(e *env, _ string) error { return e.st.DeletePasskey(e.user, 2, 0) },
		"app disabled": func(e *env, _ string) error {
			a := e.app
			a.Enabled = false
			return e.st.SaveApp(&a, []int64{e.user})
		},
		"signed out": func(e *env, s string) error {
			if c := e.call("POST", "/logout", s, nil, nil).Code; c != http.StatusSeeOther {
				e.t.Errorf("logout: %d", c)
			}
			return nil
		},
		"idle":    func(e *env, _ string) error { e.skew.Store(int64(store.IdleTimeout + time.Minute)); return nil },
		"expired": func(e *env, _ string) error { e.skew.Store(int64(store.MaxLifetime + time.Minute)); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			if err := e.st.SaveUser(e.user, "bob", false, false, []int64{e.app.ID}); err != nil {
				t.Fatal(err)
			}
			s := e.login(e.user)
			cookie := e.open(e.app, s)
			if c := e.status(e.app, cookie); c != http.StatusOK {
				t.Fatalf("before: %d", c)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ws, _, err := websocket.Dial(ctx, "ws://127.0.0.1:"+strconv.Itoa(e.app.Port)+"/ws",
				&websocket.DialOptions{Host: "one.test", HTTPHeader: http.Header{"Cookie": {cookie}}})
			if err != nil {
				t.Fatal(err)
			}
			defer ws.CloseNow()
			echo := func() error {
				if err := ws.Write(ctx, websocket.MessageText, []byte("hi")); err != nil {
					return err
				}
				_, _, err := ws.Read(ctx)
				return err
			}
			e.mgr.Sweep()
			if err := echo(); err != nil {
				t.Fatalf("WebSocket before: %v", err)
			}
			if err := revoke(e, s); err != nil {
				t.Fatal(err)
			}
			// A new request is refused at once, before any sweep.
			if c := e.status(e.app, cookie); c != http.StatusUnauthorized {
				t.Errorf("after: %d", c)
			}
			e.mgr.Sweep()
			if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
				t.Errorf("WebSocket still open: %v", err)
			}
		})
	}
}

func (e *env) appForm(a store.App) url.Values {
	return url.Values{"name": {a.Name}, "public_url": {a.PublicURL}, "port": {strconv.Itoa(a.Port)}, "upstream": {a.Upstream},
		"enabled": {"on"}, "user": {strconv.FormatInt(e.admin, 10)}}
}

func TestAdminProtection(t *testing.T) {
	e := newEnv(t)
	admin, user := e.login(e.admin), e.login(e.user)
	form := e.appForm(store.App{Name: "New", PublicURL: "https://new.test", Port: freePort(t), Upstream: "http://127.0.0.1:1"})
	const path = "/admin/apps/new"

	if w := e.call("GET", "/admin/apps", "", nil, nil); w.Code != http.StatusSeeOther {
		t.Errorf("signed out: %d", w.Code)
	}
	for _, p := range []string{"/admin/apps", "/admin/apps/new", "/admin/users", "/admin/audit", "/admin/tunnel"} {
		if w := e.call("GET", p, user, nil, nil); w.Code != http.StatusForbidden {
			t.Errorf("user opens %s: %d", p, w.Code)
		}
		if w := e.call("GET", p, admin, nil, nil); w.Code != http.StatusOK {
			t.Errorf("admin opens %s: %d", p, w.Code)
		}
	}
	if w := e.call("POST", path, user, form, nil); w.Code != http.StatusForbidden {
		t.Errorf("user saves: %d", w.Code)
	}
	for _, site := range []string{"cross-site", "same-site"} {
		if w := e.call("POST", path, admin, form, header{"Sec-Fetch-Site": site}); w.Code != http.StatusForbidden {
			t.Errorf("%s request: %d", site, w.Code)
		}
	}
	e.skew.Store(int64(6 * time.Minute))
	if w := e.call("POST", path, admin, form, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "recent passkey check") {
		t.Errorf("without a recent passkey check: %d", w.Code)
	}
	if n := len(must(e.st.Apps())); n != 2 {
		t.Fatalf("%d apps; a refused request was saved", n)
	}
	e.skew.Store(0)
	if w := e.call("POST", path, admin, form, nil); w.Code != http.StatusSeeOther {
		t.Errorf("admin saves: %d", w.Code)
	}
	for _, to := range []string{"https://evil.example", "//evil.example", `/\evil.example`, "/\t/evil.example"} {
		w := e.call("GET", "/login?next="+url.QueryEscape(to), admin, nil, nil)
		if got := w.Header().Get("Location"); got != "/" {
			t.Errorf("open redirect: %q to %q", to, got)
		}
	}
}

func TestLastAdmin(t *testing.T) {
	e := newEnv(t)
	s := e.login(e.admin)
	base := "/admin/users/" + strconv.FormatInt(e.admin, 10)
	refused := func(what, path string, form url.Values) {
		t.Helper()
		if w := e.call("POST", path, s, form, nil); w.Code != http.StatusConflict {
			t.Errorf("%s: %d", what, w.Code)
		}
	}
	refused("drop role", base, url.Values{"name": {"Zoé Admin"}, "enabled": {"on"}})
	refused("disable", base, url.Values{"name": {"Zoé Admin"}, "admin": {"on"}})
	refused("remove passkey", base+"/passkeys/1/delete", nil)
	refused("delete", base+"/delete", nil)

	id := must(e.st.CreateUser("pending", true))
	refused("delete while the other admin has not enrolled", base+"/delete", nil)
	if err := e.st.AddPasskey(id, "key", &webauthn.Credential{ID: []byte("p")}); err != nil {
		t.Fatal(err)
	}
	if w := e.call("POST", base+"/delete", s, nil, nil); w.Code != http.StatusSeeOther {
		t.Errorf("another admin exists: %d", w.Code)
	}
}

func TestPorts(t *testing.T) {
	e := newEnv(t)
	s := e.login(e.admin)
	cookie := e.open(e.other, s)
	edit := func(a store.App) int {
		return e.call("POST", "/admin/apps/"+strconv.FormatInt(a.ID, 10), s, e.appForm(a), nil).Code
	}

	busy := must(net.Listen("tcp", "127.0.0.1:0"))
	defer busy.Close()
	a := e.app
	a.Port = busy.Addr().(*net.TCPAddr).Port
	if c := edit(a); c != http.StatusSeeOther {
		t.Fatalf("save: %d", c)
	}
	if ok, problem := e.mgr.Status(a.ID); ok || problem == "" {
		t.Errorf("port in use not reported: %v %q", ok, problem)
	}
	if _, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(e.app.Port)); err == nil {
		t.Error("the old port is still open")
	}
	if c := e.status(e.other, cookie); c != http.StatusOK {
		t.Errorf("other app disturbed: %d", c)
	}
	busy.Close()
	e.mgr.Reconcile()
	if ok, problem := e.mgr.Status(a.ID); !ok || problem != "" {
		t.Errorf("not recovered: %v %q", ok, problem)
	}

	for name, change := range map[string]func(*store.App){
		"port of another app": func(a *store.App) { a.Port = e.other.Port },
		"sign-in port":        func(a *store.App) { a.Port = 7000 },
		"port 0":              func(a *store.App) { a.Port = 0 },
		"host of another app": func(a *store.App) { a.PublicURL = "https://TWO.example/" },
		"sign-in host":        func(a *store.App) { a.PublicURL = "https://auth.test" },
		"public http":         func(a *store.App) { a.PublicURL = "http://one.test" },
		"public path":         func(a *store.App) { a.PublicURL = "https://one.test/x" },
		"loop to itself":      func(a *store.App) { a.Upstream = "http://127.0.0.1:" + strconv.Itoa(a.Port) },
		"loop to another":     func(a *store.App) { a.Upstream = "http://localhost:" + strconv.Itoa(e.other.Port) },
		"file upstream":       func(a *store.App) { a.Upstream = "file:///etc" },
	} {
		b := a
		change(&b)
		if c := edit(b); c != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, c)
		}
	}
}

func TestInvites(t *testing.T) {
	e := newEnv(t)
	w := e.call("POST", "/admin/users", e.login(e.admin), url.Values{"name": {"eve<script>"}}, nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "https://auth.test/enroll#") || strings.Contains(body, "eve<script>") {
		t.Fatalf("%d %s", w.Code, body)
	}
	_, rest, _ := strings.Cut(body, "/enroll#")
	hash := store.Hash(rest[:43])
	u, err := e.st.InviteUser(hash)
	if err != nil {
		t.Fatal(err)
	}
	e.skew.Store(int64(store.InviteTTL + time.Second))
	if _, err := e.st.InviteUser(hash); err == nil {
		t.Error("expired link still works")
	}
	e.skew.Store(0)
	if err := e.st.RedeemInvite(hash, u.ID, "k", &webauthn.Credential{ID: []byte("a")}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RedeemInvite(hash, u.ID, "k", &webauthn.Credential{ID: []byte("b")}); err == nil {
		t.Error("link worked twice")
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t)
	from := func(ip string) int {
		return e.call("POST", "/api/login/begin", "", nil, header{"CF-Connecting-IP": ip}).Code
	}
	last := 0
	for range 30 {
		last = from("203.0.113.1")
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("30 attempts: %d", last)
	}
	if c := from("203.0.113.2"); c != http.StatusOK {
		t.Errorf("another visitor: %d", c)
	}
}

func TestClientIP(t *testing.T) {
	for _, c := range []struct{ remote, cf, want string }{
		{"127.0.0.1:1", "203.0.113.1", "203.0.113.1"},
		{"[::1]:1", "2001:db8::1", "2001:db8::1"},
		{"192.0.2.5:1", "203.0.113.1", "192.0.2.5"},
		{"127.0.0.1:1", "<b>", "127.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set("CF-Connecting-IP", c.cf)
		if got := auth.ClientIP(r); got != c.want {
			t.Errorf("%v: %s", c, got)
		}
	}
}
