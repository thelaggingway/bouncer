//go:build !desktop

package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/thelaggingway/bouncer/internal/desktop"
)

// Headless build: runs one profile until interrupted and prints the web
// admin URL and alarms. Create profiles with the GUI build, or with
// --new-local for a quick Local profile.
func main() {
	dir := flag.String("config", desktop.DefaultDir(), "config directory")
	id := flag.String("profile", "", "profile to run (default: the active one)")
	newLocal := flag.String("new-local", "", "create a Local profile with this name first")
	var lo desktop.LocalOptions
	flag.StringVar(&lo.ProxyAddr, "proxy-addr", "", "Local mode proxy listener (default 127.0.0.1:8443)")
	flag.StringVar(&lo.ReverseAddr, "reverse-addr", "", "Local mode bootstrap/reverse listener (default 127.0.0.1:8081)")
	flag.Parse()
	if err := run(*dir, *id, *newLocal, lo); err != nil {
		fmt.Fprintln(os.Stderr, "bouncer-desktop:", err)
		os.Exit(1)
	}
}

func run(dir, id, newLocal string, lo desktop.LocalOptions) error {
	app, keys, err := newApp(dir, func(a desktop.Alarm) { fmt.Fprintf(os.Stderr, "%s: %s\n", a.Title(), a.Body()) }, lo)
	if err != nil {
		return err
	}
	defer app.Close()
	if newLocal != "" {
		c, err := app.CreateProfile(ProfileInput{Name: newLocal, Mode: string(desktop.ModeLocal)})
		if err != nil {
			return err
		}
		id = c.ID
	}
	if id == "" {
		list, err := app.Profiles()
		if err != nil {
			return err
		}
		for _, p := range list {
			if p.Active {
				id = p.ID
			}
		}
		if id == "" {
			return fmt.Errorf("no active profile: pass --profile or --new-local (built without the desktop tag; see the package doc)")
		}
	}
	url, err := app.Open(id)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "profile %s running (keys in %s)\n", id, keys)
	if l, ok := app.mgr.Active().(*desktop.Local); ok {
		fmt.Fprintf(os.Stderr, "proxy %s, bootstrap %s\n", l.ProxyURL(), l.ReverseURL())
	}
	fmt.Println(url)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	return nil
}
