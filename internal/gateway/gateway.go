// Package gateway sets up and runs a gateway. The Windows program and the
// Android app are both thin layers over it.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/MrCruello/passkey-gateway/internal/auth"
	"github.com/MrCruello/passkey-gateway/internal/proxy"
	"github.com/MrCruello/passkey-gateway/internal/store"
	"github.com/MrCruello/passkey-gateway/internal/web"
)

func dbPath(dir string) string { return filepath.Join(dir, "gateway.db") }

// LogPath is where background versions write their log.
func LogPath(dir string) string { return filepath.Join(dir, "gateway.log") }

// Exists reports whether dir holds a gateway.
func Exists(dir string) bool {
	_, err := os.Stat(dbPath(dir))
	return err == nil
}

func openExisting(dir string) (*store.Store, error) {
	if _, err := os.Stat(dbPath(dir)); err != nil {
		return nil, fmt.Errorf("no gateway data in %s (%w); run setup first, or pass -data", dir, err)
	}
	return store.Open(dbPath(dir))
}

// Link is the result of a setup.
type Link struct {
	URL     string // one-time enrollment link for the first administrator
	Host    string // sign-in hostname
	Ingress string // cloudflared rules
}

// Messages name command-line options, because the Android app cannot cause them.

// Setup creates a gateway in dir. secure must create the folder and keep other
// users out of it.
func Setup(dir, rawURL string, port int, bind, admin string, secure func(string) error) (*Link, error) {
	authURL, err := proxy.ParsePublicURL(rawURL)
	if err != nil {
		return nil, err
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("the port must be between 1 and 65535")
	}
	if _, err := netip.ParseAddr(bind); err != nil {
		return nil, errors.New("-bind must be an IP address")
	}
	if admin, err = store.CleanName(admin); err != nil {
		return nil, fmt.Errorf("administrator: %w", err)
	}
	if Exists(dir) {
		return nil, fmt.Errorf("%s already holds a gateway; use recover-admin for a new enrollment link", dir)
	}
	empty := func() error {
		if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
			return fmt.Errorf("%s is not empty; remove its contents or pass another folder with -data", dir)
		}
		return nil
	}
	if err := empty(); err != nil {
		return nil, err
	}
	if err := secure(dir); err != nil {
		return nil, fmt.Errorf("prepare %s: %w", dir, err)
	}
	// Again, now that nobody else can add anything.
	if err := empty(); err != nil {
		return nil, err
	}
	token, err := create(dbPath(dir), map[string]string{"auth_url": authURL.String(), "port": strconv.Itoa(port), "bind": bind}, admin)
	if err != nil {
		// Leave nothing half made, so that setup can run again.
		for _, suffix := range []string{"", "-wal", "-shm"} {
			os.Remove(dbPath(dir) + suffix)
		}
		return nil, err
	}
	return &Link{
		URL:     web.EnrollURL(authURL.String(), token),
		Host:    authURL.Hostname(),
		Ingress: web.Ingress(authURL, port, nil),
	}, nil
}

func create(path string, settings map[string]string, admin string) (token string, err error) {
	st, err := store.Open(path)
	if err != nil {
		return "", err
	}
	defer st.Close()
	for k, v := range settings {
		if err := st.SetSetting(k, v); err != nil {
			return "", err
		}
	}
	id, err := st.CreateUser(admin, true)
	if err != nil {
		return "", err
	}
	return st.CreateInvite(id)
}

// RecoverAdmin returns an enrollment link for an administrator, creating the
// account or turning it back on if needed. from says who asked, for the audit log.
func RecoverAdmin(dir, name, from string) (string, error) {
	st, err := openExisting(dir)
	if err != nil {
		return "", err
	}
	defer st.Close()
	authURL, err := st.Setting("auth_url")
	if err != nil {
		return "", err
	}
	u, err := st.UserByName(name)
	var id int64
	switch {
	case errors.Is(err, store.ErrNotFound):
		if name, err = store.CleanName(name); err != nil {
			return "", fmt.Errorf("administrator: %w", err)
		}
		if id, err = st.CreateUser(name, true); err != nil {
			return "", err
		}
	case err != nil:
		return "", err
	default:
		id = u.ID
		if err := st.UpdateUser(id, u.Name, true, false); err != nil {
			return "", err
		}
	}
	token, err := st.CreateInvite(id)
	if err != nil {
		return "", err
	}
	if err := st.Audit("administrator recovery", from, "", name); err != nil {
		return "", err
	}
	return web.EnrollURL(authURL, token), nil
}

// Running gives access to a gateway while Run is active.
type Running struct {
	st      *store.Store
	mgr     *proxy.Manager
	authURL *url.URL
	port    int
}

// AppStatus describes one application's port.
type AppStatus struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Port     int    `json:"port"`
	Upstream string `json:"upstream"`
	Enabled  bool   `json:"enabled"`
	Open     bool   `json:"open"`
	Problem  string `json:"problem"`
}

func (r *Running) AuthURL() string { return r.authURL.String() }

// Status returns every application and the matching cloudflared rules.
func (r *Running) Status() (apps []AppStatus, ingress string, err error) {
	list, err := r.st.Apps()
	if err != nil {
		return nil, "", err
	}
	apps = []AppStatus{}
	for _, a := range list {
		open, problem := r.mgr.Status(a.ID)
		apps = append(apps, AppStatus{a.Name, a.PublicURL, a.Port, a.Upstream, a.Enabled, open, problem})
	}
	return apps, web.Ingress(r.authURL, r.port, list), nil
}

// Run serves the gateway in dir until ctx ends. It calls ready once every port
// has been opened or has reported its problem.
func Run(ctx context.Context, dir, version string, logTo io.Writer, ready func(*Running)) error {
	log := slog.New(slog.NewTextHandler(logTo, nil))
	err := run(ctx, dir, version, log, ready)
	if err != nil {
		log.Error("gateway stopped", "err", err)
	}
	return err
}

func run(ctx context.Context, dir, version string, log *slog.Logger, ready func(*Running)) error {
	st, err := openExisting(dir)
	if err != nil {
		return err
	}
	defer st.Close()
	settings := map[string]string{}
	for _, k := range []string{"auth_url", "port", "bind"} {
		if settings[k], err = st.Setting(k); err != nil {
			return fmt.Errorf("setting %s: %w", k, err)
		}
	}
	authURL, err := url.Parse(settings["auth_url"])
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(settings["port"])
	if err != nil {
		return err
	}
	as, err := auth.New(st, authURL)
	if err != nil {
		return err
	}
	mgr := proxy.NewManager(st, as, authURL, settings["bind"], log)
	handler, err := web.New(st, as, mgr, authURL, port, log)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(settings["bind"], settings["port"]))
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	defer mgr.Close()
	if err := mgr.Reconcile(); err != nil {
		srv.Close()
		return err
	}
	log.Info("gateway running", "version", version, "signin", authURL.String(), "port", port)
	ready(&Running{st: st, mgr: mgr, authURL: authURL, port: port})

	// Catches expiry, command-line changes and ports that have become free.
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("gateway stopping")
			stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			srv.Shutdown(stop)
			return nil
		case err := <-failed:
			return err
		case <-tick.C:
			as.Cleanup()
			if err := st.Cleanup(); err != nil {
				log.Error("cleanup failed", "err", err)
			}
			if err := mgr.Reconcile(); err != nil {
				log.Error("ports not updated", "err", err)
			}
			mgr.Sweep()
		}
	}
}
