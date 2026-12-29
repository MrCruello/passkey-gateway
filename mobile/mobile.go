// Package mobile is the gateway as the Android app sees it. gomobile turns it
// into a Java library, which limits the types that functions can use.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/MrCruello/passkey-gateway/internal/gateway"
	"github.com/MrCruello/passkey-gateway/internal/proxy"
)

var (
	control sync.Mutex // serializes Start and Stop

	mu      sync.Mutex // guards the fields below
	running *gateway.Running
	cancel  context.CancelFunc
	done    chan struct{}
	problem string
)

// IsSetUp reports whether dir holds a gateway.
func IsSetUp(dir string) bool { return gateway.Exists(dir) }

// CleanURL checks a gateway address and adds https:// when it is missing.
func CleanURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := proxy.ParsePublicURL(raw)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// Setup creates a gateway and returns the first enrollment link.
func Setup(dir, authURL string, port int, admin string) (string, error) {
	authURL, err := CleanURL(authURL)
	if err != nil {
		return "", err
	}
	if admin = strings.TrimSpace(admin); admin == "" {
		return "", errors.New("enter a name for the administrator")
	}
	if port < 1024 {
		return "", errors.New("the port must be between 1024 and 65535; Android reserves the lower ones")
	}
	link, err := gateway.Setup(dir, authURL, port, "127.0.0.1", admin, func(d string) error { return os.MkdirAll(d, 0o700) })
	if err != nil {
		return "", err
	}
	return link.URL, nil
}

// RecoverAdmin returns a new enrollment link for an administrator.
func RecoverAdmin(dir, name string) (string, error) {
	if name = strings.TrimSpace(name); name == "" {
		return "", errors.New("enter the administrator's name")
	}
	return gateway.RecoverAdmin(dir, name, "Android app")
}

// Start runs the gateway in the background. It returns once the gateway answers
// or could not start, and does nothing if it runs already.
func Start(dir, version string) error {
	control.Lock()
	defer control.Unlock()
	mu.Lock()
	active := running != nil
	mu.Unlock()
	if active {
		return nil
	}
	log, err := gateway.OpenLog(gateway.LogPath(dir))
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(context.Background())
	ready := make(chan struct{})
	ended := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		err := gateway.Run(ctx, dir, version, log, func(r *gateway.Running) {
			mu.Lock()
			running, cancel, done, problem = r, stop, ended, ""
			mu.Unlock()
			close(ready)
		})
		mu.Lock()
		running, cancel, done = nil, nil, nil
		if err != nil {
			problem = err.Error()
		}
		mu.Unlock()
		stop()
		log.Close()
		result <- err
		close(ended)
	}()
	select {
	case <-ready:
		return nil
	case err := <-result:
		return err
	}
}

// Stop ends the gateway and waits until its ports are closed.
func Stop() {
	control.Lock()
	defer control.Unlock()
	mu.Lock()
	stop, ended := cancel, done
	problem = ""
	mu.Unlock()
	if stop != nil {
		stop()
		<-ended
	}
}

type state struct {
	Running bool                `json:"running"`
	Problem string              `json:"problem"`
	AuthURL string              `json:"authUrl"`
	Ingress string              `json:"ingress"`
	Apps    []gateway.AppStatus `json:"apps"`
}

// State returns the current state as JSON.
func State() string {
	mu.Lock()
	r := running
	s := state{Running: r != nil, Problem: problem, Apps: []gateway.AppStatus{}}
	mu.Unlock()
	if r != nil {
		s.AuthURL = r.AuthURL()
		// Fails only if the gateway stops at this very moment.
		if apps, ingress, err := r.Status(); err == nil {
			s.Apps, s.Ingress = apps, ingress
		}
	}
	b, _ := json.Marshal(s)
	return string(b)
}

// RecentLog returns the end of the log, at most maxBytes of it.
func RecentLog(dir string, maxBytes int) string {
	f, err := os.Open(gateway.LogPath(dir))
	if err != nil {
		return ""
	}
	defer f.Close()
	cut := false
	if info, err := f.Stat(); err == nil && info.Size() > int64(maxBytes) {
		f.Seek(-int64(maxBytes), io.SeekEnd)
		cut = true
	}
	b, _ := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	text := string(b)
	if cut {
		_, text, _ = strings.Cut(text, "\n") // drop the partial first line
	}
	return text
}
