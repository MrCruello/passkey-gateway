// Command passkey-gateway protects HTTP applications behind passkey sign-in.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/MrCruello/passkey-gateway/internal/auth"
	"github.com/MrCruello/passkey-gateway/internal/proxy"
	"github.com/MrCruello/passkey-gateway/internal/store"
	"github.com/MrCruello/passkey-gateway/internal/web"
	"github.com/MrCruello/passkey-gateway/internal/winsvc"
)

var version = "dev"

const usage = `Passkey Gateway: passkey sign-in in front of your HTTP applications.

Usage: passkey-gateway <command> [options]

  setup           create the configuration and print the first enrollment link
  run             run in this window
  install         install or update the Windows service, and start it
  uninstall       remove the Windows service (your data is kept)
  start, stop     control the Windows service
  recover-admin   print a new administrator enrollment link
  version         print the version

Add -h after a command to see its options.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	if err := command(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func command(name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	data := fs.String("data", winsvc.DefaultDataDir(), "data folder")
	switch name {
	case "setup":
		authURL := fs.String("auth-url", "", "public sign-in address, e.g. https://auth.example.com (required)")
		port := fs.Int("port", 7000, "gateway port for the sign-in address")
		bind := fs.String("bind", "127.0.0.1", "IP address to listen on; keep the default when cloudflared runs on this machine")
		admin := fs.String("admin", "admin", "name of the first administrator")
		fs.Parse(args)
		return setup(*data, *authURL, *port, *bind, *admin)
	case "run":
		fs.Parse(args)
		if winsvc.IsService() {
			return winsvc.Run(func(ctx context.Context, ready func()) error { return serve(ctx, *data, true, ready) })
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return serve(ctx, *data, false, func() {})
	case "install":
		fs.Parse(args)
		dir, err := filepath.Abs(*data)
		if err != nil {
			return err
		}
		if _, err := os.Stat(dbPath(dir)); err != nil {
			return errors.New("run setup first")
		}
		if err := winsvc.Install(dir); err != nil {
			return err
		}
		fmt.Println("The service is installed and running. It starts with Windows.")
		return nil
	case "uninstall":
		fs.Parse(args)
		if err := winsvc.Uninstall(); err != nil {
			return err
		}
		fmt.Println("The service was removed. Your data is still in", *data)
		return nil
	case "start":
		fs.Parse(args)
		return winsvc.Start()
	case "stop":
		fs.Parse(args)
		return winsvc.Stop()
	case "recover-admin":
		admin := fs.String("name", "admin", "administrator to recover, or to create if there is none by that name")
		fs.Parse(args)
		return recoverAdmin(*data, *admin)
	case "version":
		fmt.Println(version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q; run passkey-gateway help", name)
}

func dbPath(dir string) string { return filepath.Join(dir, "gateway.db") }

func openExisting(dir string) (*store.Store, error) {
	if _, err := os.Stat(dbPath(dir)); err != nil {
		return nil, fmt.Errorf("no gateway data in %s (%w); run setup first, or pass -data", dir, err)
	}
	return store.Open(dbPath(dir))
}

func setup(dir, rawURL string, port int, bind, admin string) error {
	if rawURL == "" {
		return errors.New("setup needs -auth-url, e.g. -auth-url https://auth.example.com")
	}
	authURL, err := proxy.ParsePublicURL(rawURL)
	if err != nil {
		return err
	}
	if port < 1 || port > 65535 {
		return errors.New("the port must be between 1 and 65535")
	}
	if _, err := netip.ParseAddr(bind); err != nil {
		return errors.New("-bind must be an IP address")
	}
	if _, err := os.Stat(dbPath(dir)); err == nil {
		return fmt.Errorf("%s already holds a gateway; use recover-admin for a new enrollment link", dir)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s is not empty; remove its contents or pass another folder with -data", dir)
	}
	if err := winsvc.SecureDir(dir); err != nil {
		return fmt.Errorf("prepare %s: %w", dir, err)
	}
	st, err := store.Open(dbPath(dir))
	if err != nil {
		return err
	}
	defer st.Close()
	for k, v := range map[string]string{"auth_url": authURL.String(), "port": strconv.Itoa(port), "bind": bind} {
		if err := st.SetSetting(k, v); err != nil {
			return err
		}
	}
	id, err := st.CreateUser(admin, true)
	if err != nil {
		return err
	}
	token, err := st.CreateInvite(id)
	if err != nil {
		return err
	}
	fmt.Printf(`Setup complete. Data folder: %s

1. Point the tunnel at the gateway. In cloudflared's config.yml:

%s
   Then create the DNS record:
   cloudflared tunnel route dns <tunnel name> %s

2. Start the gateway: passkey-gateway install   (or: passkey-gateway run)

3. Open this link within 24 hours to create the first administrator's passkey:

   %s

Anyone with the link can become administrator, so keep it private.
`, dir, web.Ingress(authURL, port, nil), authURL.Hostname(), web.EnrollURL(authURL.String(), token))
	return nil
}

func recoverAdmin(dir, name string) error {
	st, err := openExisting(dir)
	if err != nil {
		return err
	}
	defer st.Close()
	authURL, err := st.Setting("auth_url")
	if err != nil {
		return err
	}
	u, err := st.UserByName(name)
	var id int64
	switch {
	case errors.Is(err, store.ErrNotFound):
		if id, err = st.CreateUser(name, true); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		id = u.ID
		if err := st.UpdateUser(id, u.Name, true, false); err != nil {
			return err
		}
	}
	token, err := st.CreateInvite(id)
	if err != nil {
		return err
	}
	if err := st.Audit("administrator recovery", "command line", "", name); err != nil {
		return err
	}
	fmt.Printf("Open this link within 24 hours to create a passkey for %s:\n\n   %s\n\nExisting passkeys still work. Remove lost ones in the administration pages.\n", name, web.EnrollURL(authURL, token))
	return nil
}

func serve(ctx context.Context, dir string, service bool, ready func()) error {
	var out io.Writer = os.Stderr
	if service {
		f, err := newLogFile(filepath.Join(dir, "gateway.log"))
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	err := serveLogged(ctx, dir, log, ready)
	if err != nil {
		log.Error("gateway stopped", "err", err)
	}
	return err
}

func serveLogged(ctx context.Context, dir string, log *slog.Logger, ready func()) error {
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
	ready()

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

// logFile keeps the current log and one older file of up to 10 MB each.
type logFile struct {
	path string
	f    *os.File
	size int64
}

const maxLog = 10 << 20

func newLogFile(path string) (*logFile, error) {
	l := &logFile{path: path}
	return l, l.open()
}

func (l *logFile) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, info.Size()
	return nil
}

// Write is called by one goroutine at a time; slog holds a lock around it.
func (l *logFile) Write(p []byte) (int, error) {
	if l.size > maxLog {
		l.f.Close()
		os.Rename(l.path, l.path+".old")
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *logFile) Close() error { return l.f.Close() }
