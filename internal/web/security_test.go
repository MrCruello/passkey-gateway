package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MrCruello/passkey-gateway/internal/store"
)

// serveWith points the first app at another application.
func (e *env) serveWith(h http.HandlerFunc) store.App {
	e.t.Helper()
	up := httptest.NewServer(h)
	e.t.Cleanup(up.Close)
	a := e.app
	a.Upstream = up.URL
	if err := e.st.SaveApp(&a, []int64{e.admin}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.mgr.Reconcile(); err != nil {
		e.t.Fatal(err)
	}
	return a
}

func TestFloodDoesNotLockOthersOut(t *testing.T) {
	e := newEnv(t)
	begin := func(ip string) int {
		return e.call("POST", "/api/login/begin", "", nil, header{"CF-Connecting-IP": ip}).Code
	}
	for i := range 20001 {
		if c := begin(fmt.Sprintf("2001:db8:%x:%x::1", i>>12, i&0xfff)); c != http.StatusOK {
			t.Fatalf("visitor %d: %d", i, c)
		}
	}
	if c := begin("203.0.113.77"); c != http.StatusOK {
		t.Errorf("visitor after a flood: %d", c)
	}
}

// Anything but WebSocket would let a visitor speak to the app directly.
func TestOnlyWebSocketUpgrades(t *testing.T) {
	e := newEnv(t)
	cookie := e.open(e.app, e.login(e.admin))
	var stubborn bool // answers an upgrade that was not passed on
	a := e.serveWith(func(w http.ResponseWriter, r *http.Request) {
		if up := r.Header.Get("Upgrade") + r.Header.Get("HTTP2-Settings"); up != "" {
			t.Errorf("the app received an upgrade: %q", up)
		}
		if stubborn {
			conn, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
			conn.Close()
		}
	})
	for _, up := range []string{"h2c", "websocket, h2c", "other"} {
		for _, stubborn = range []bool{false, true} {
			conn := must(net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(a.Port)))
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: one.test\r\nCookie: %s\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: %s\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", cookie, up)
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			conn.Close()
			if err != nil || res.StatusCode == http.StatusSwitchingProtocols {
				t.Errorf("%s, stubborn %t: %v %v", up, stubborn, res, err)
			}
		}
	}
}

func TestLookAlikeHeaders(t *testing.T) {
	e := newEnv(t)
	e.visit(e.app, "/", header{"Cookie": e.open(e.app, e.login(e.admin)),
		"X.Gateway.User": "root", "X-Gateway_User": "root", "X~Forwarded!For": "root", "X.Real.Ip": "root", "X-Mine.1": "kept"})
	for name, v := range e.last.Load().Header {
		if v[0] == "root" {
			t.Errorf("the app received %s", name)
		}
	}
	if e.last.Load().Header.Get("X-Mine.1") != "kept" {
		t.Error("an unrelated header was removed")
	}
}

func TestNamelessCookie(t *testing.T) {
	e := newEnv(t)
	cookie := e.open(e.app, e.login(e.admin))
	a := e.serveWith(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Set-Cookie"] = []string{"=" + appCookie + "=evil; Path=/", " = " + appCookie + "=evil", "mine=1"}
	})
	if got := e.visit(a, "/", header{"Cookie": cookie}).Header["Set-Cookie"]; len(got) != 1 || got[0] != "mine=1" {
		t.Errorf("cookies passed on: %q", got)
	}
}

// A user form may still list an app that was deleted meanwhile.
func TestUserFormWithDeletedApp(t *testing.T) {
	e := newEnv(t)
	s := e.login(e.admin)
	path := fmt.Sprintf("/admin/users/%d", e.user)
	save := func(form url.Values) int { return e.call("POST", path, s, form, nil).Code }
	id := strconv.FormatInt
	if c := save(url.Values{"name": {"bob"}, "enabled": {"on"}, "app": {id(e.app.ID, 10), id(e.other.ID, 10)}}); c != http.StatusSeeOther {
		t.Fatalf("give access: %d", c)
	}
	if err := e.st.DeleteApp(e.other.ID); err != nil {
		t.Fatal(err)
	}
	if c := save(url.Values{"name": {"bob"}, "enabled": {"on"}, "admin": {"on"}, "app": {id(e.other.ID, 10)}}); c != http.StatusSeeOther {
		t.Errorf("save with a deleted app: %d", c)
	}
	if u, access := must(e.st.User(e.user)), must(e.st.UserAccess(e.user)); !u.Admin || len(access) != 0 {
		t.Errorf("administrator=%t, access=%v", u.Admin, access)
	}
	if log := must(e.st.AuditLog(0, 1)); len(log) != 1 || log[0].Event != "changed user" || !strings.Contains(log[0].Detail, "administrator=true") {
		t.Errorf("audit log: %v", log)
	}
}

func TestEmptyAttemptsAreNotLogged(t *testing.T) {
	e := newEnv(t)
	if c := e.call("POST", "/api/login/finish", "", nil, nil).Code; c != http.StatusBadRequest {
		t.Errorf("finish without begin: %d", c)
	}
	if log := must(e.st.AuditLog(0, 10)); len(log) != 0 {
		t.Errorf("audit log: %v", log)
	}
	// A real attempt that fails still is.
	w := e.call("POST", "/api/login/begin", "", nil, nil)
	c := cookieFrom(w.Result(), ceremonyCookie)
	if c == nil {
		t.Fatal("no attempt started")
	}
	e.call("POST", "/api/login/finish", "", nil, header{"Cookie": c.Name + "=" + c.Value})
	if log := must(e.st.AuditLog(0, 10)); len(log) != 1 || log[0].Event != "sign-in failed" {
		t.Errorf("audit log after a failed attempt: %v", log)
	}
}
