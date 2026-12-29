package mobile

import (
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func port(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func status(t *testing.T, port int, host string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+strconv.Itoa(port)+"/login", nil)
	req.Host = host
	req.Close = true
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

func TestLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gateway")
	p := port(t)
	if IsSetUp(dir) {
		t.Fatal("set up before setup")
	}
	if err := Start(dir, "test"); err == nil {
		t.Fatal("started without setup")
	}
	if _, err := Setup(dir, "not a url", p, "admin"); err == nil || IsSetUp(dir) {
		t.Fatalf("bad address accepted: %v", err)
	}
	if _, err := Setup(dir, "auth.example.com", 80, "admin"); err == nil || IsSetUp(dir) {
		t.Fatalf("reserved port accepted: %v", err)
	}
	link, err := Setup(dir, "auth.example.com", p, "admin")
	if err != nil || !strings.HasPrefix(link, "https://auth.example.com/enroll#") {
		t.Fatal(link, err)
	}
	for range 2 { // it can be started again after a stop
		for range 2 { // starting twice is harmless
			if err := Start(dir, "test"); err != nil {
				t.Fatal(err)
			}
		}
		var s state
		if err := json.Unmarshal([]byte(State()), &s); err != nil || !s.Running || s.AuthURL != "https://auth.example.com" || !strings.Contains(s.Ingress, strconv.Itoa(p)) {
			t.Fatalf("state %+v, %v", s, err)
		}
		if c := status(t, p, "auth.example.com"); c != 200 {
			t.Errorf("sign-in page: %d", c)
		}
		if c := status(t, p, "evil.example"); c != 421 {
			t.Errorf("wrong host: %d", c)
		}
		if again, err := RecoverAdmin(dir, "admin"); err != nil || again == link {
			t.Errorf("recovery: %s %v", again, err)
		}
		Stop()
		Stop()
		if c := status(t, p, "auth.example.com"); c != 0 {
			t.Errorf("still answering after stop: %d", c)
		}
	}
	if log := RecentLog(dir, 200); len(log) == 0 || len(log) > 200 || !strings.HasPrefix(log, "time=") {
		t.Errorf("log %q", log)
	}
}

func TestPortInUse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gateway")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(dir, "auth.example.com", l.Addr().(*net.TCPAddr).Port, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := Start(dir, "test"); err == nil {
		t.Fatal("no error")
	}
	if !strings.Contains(State(), "address already in use") && !strings.Contains(State(), "Only one usage") {
		t.Error(State())
	}
	l.Close()
	if err := Start(dir, "test"); err != nil {
		t.Error("not recovered:", err)
	}
	Stop()
}

func TestCleanURL(t *testing.T) {
	for raw, want := range map[string]string{
		" Auth.Example.com/ ":   "https://auth.example.com",
		"https://a.example.com": "https://a.example.com",
		"http://a.example.com":  "",
		"javascript:alert(1)":   "",
		"":                      "",
	} {
		if got, err := CleanURL(raw); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", raw, got, err)
		}
	}
}
