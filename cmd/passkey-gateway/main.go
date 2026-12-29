// Command passkey-gateway protects HTTP applications behind passkey sign-in.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/MrCruello/passkey-gateway/internal/gateway"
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
		if *authURL == "" {
			return errors.New("setup needs -auth-url, e.g. -auth-url https://auth.example.com")
		}
		link, err := gateway.Setup(*data, *authURL, *port, *bind, *admin, winsvc.SecureDir)
		if err != nil {
			return err
		}
		fmt.Printf(setupDone, *data, link.Ingress, link.Host, link.URL)
		return nil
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
		if !gateway.Exists(dir) {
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
		link, err := gateway.RecoverAdmin(*data, *admin, "command line")
		if err != nil {
			return err
		}
		fmt.Printf("Open this link within 24 hours to create a passkey for %s:\n\n   %s\n\nExisting passkeys still work. Remove lost ones in the administration pages.\n", *admin, link)
		return nil
	case "version":
		fmt.Println(version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q; run passkey-gateway help", name)
}

const setupDone = `Setup complete. Data folder: %s

1. Point the tunnel at the gateway. In cloudflared's config.yml:

%s
   Then create the DNS record:
   cloudflared tunnel route dns <tunnel name> %s

2. Start the gateway: passkey-gateway install   (or: passkey-gateway run)

3. Open this link within 24 hours to create the first administrator's passkey:

   %s

Anyone with the link can become administrator, so keep it private.
`

func serve(ctx context.Context, dir string, service bool, ready func()) error {
	var out io.Writer = os.Stderr
	if service {
		f, err := gateway.OpenLog(gateway.LogPath(dir))
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	return gateway.Run(ctx, dir, version, out, func(*gateway.Running) { ready() })
}
