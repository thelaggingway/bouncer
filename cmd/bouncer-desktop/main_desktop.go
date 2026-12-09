//go:build desktop

package main

import (
	"context"
	"embed"
	"fmt"
	"log"
	"time"

	"github.com/gen2brain/beeep"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/thelaggingway/bouncer/internal/desktop"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	notify := func(a desktop.Alarm) {
		if err := beeep.Notify(a.Title(), a.Body(), ""); err != nil {
			log.Printf("notification: %v", err)
		}
	}
	app, _, err := newApp(desktop.DefaultDir(), notify, desktop.LocalOptions{})
	if err != nil {
		log.Fatal(err)
	}
	acts := &actions{app: app, stop: make(chan struct{})}
	var endTray func()
	err = wails.Run(&options.App{
		Title:             "Bouncer Desktop",
		Width:             1180,
		Height:            820,
		MinWidth:          720,
		MinHeight:         520,
		HideWindowOnClose: true, // keep running in the tray or menu bar
		AssetServer:       &assetserver.Options{Assets: assets},
		Menu:              appMenu(acts), // macOS: the Bouncer menu; elsewhere nil
		Bind:              []any{app},
		OnStartup: func(ctx context.Context) {
			acts.ctx = ctx
			endTray = startTray(acts)
		},
		OnShutdown: func(context.Context) {
			close(acts.stop)
			if endTray != nil {
				endTray()
			}
			app.Close()
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}

// actions are what the tray (Linux, Windows) or the Bouncer menu (macOS) do.
type actions struct {
	app  *App
	ctx  context.Context
	stop chan struct{}
}

func (a *actions) say(title, msg string) { beeep.Notify(title, msg, "") }

func (a *actions) open() { runtime.WindowShow(a.ctx) }

// profiles returns the window to the profile switcher.
func (a *actions) profiles() {
	runtime.WindowReloadApp(a.ctx)
	runtime.WindowShow(a.ctx)
}

func (a *actions) quickMint() {
	cmd, err := a.app.QuickMint()
	if err != nil {
		a.say("Quick Mint failed", err.Error())
		return
	}
	if err := runtime.ClipboardSetText(a.ctx, cmd); err != nil {
		a.say("Quick Mint", "Minted, but copying failed: "+err.Error())
		return
	}
	a.say("Quick Mint", "1h box setup command copied to the clipboard.")
}

func (a *actions) killSwitch() {
	answer, err := runtime.MessageDialog(a.ctx, runtime.MessageDialogOptions{Type: runtime.QuestionDialog,
		Title: "Kill switch", Message: "Revoke every live box token for this profile? Boxes lose access at once.",
		Buttons: []string{"Revoke all", "Cancel"}, DefaultButton: "Cancel", CancelButton: "Cancel"})
	if err != nil || (answer != "Revoke all" && answer != "Yes") {
		return
	}
	n, err := a.app.KillSwitch()
	if err != nil {
		a.say("Kill switch failed", err.Error())
		return
	}
	a.say("Kill switch", fmt.Sprintf("Revoked %d tokens.", n))
}

func (a *actions) quit() { runtime.Quit(a.ctx) }

// watch calls show with the running profile's status every few seconds.
func (a *actions) watch(show func(text string, h desktop.Health)) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		text, h := "No profile running", desktop.Health("")
		if st, err := a.app.Status(); err == nil {
			h = st.Health
			text = fmt.Sprintf("%s · %s · bundle v%d · nodes %d/%d", st.Profile, st.Health, st.BundleVersion, st.NodesHealthy, st.NodesTotal)
		}
		show(text, h)
		select {
		case <-a.stop:
			return
		case <-t.C:
		}
	}
}
