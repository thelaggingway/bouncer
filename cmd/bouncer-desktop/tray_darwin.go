//go:build desktop && darwin

package main

import (
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/menu/keys"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/thelaggingway/bouncer/internal/desktop"
)

// On macOS a status-bar tray library would replace the NSApplication
// delegate Wails relies on, so the tray's actions live in a Bouncer menu in
// the menu bar instead. The status line and window title show health.
var statusItem *menu.MenuItem

func appMenu(a *actions) *menu.Menu {
	m := menu.NewMenu()
	m.Append(menu.AppMenu())
	m.Append(menu.EditMenu()) // copy and paste in the web admin
	b := m.AddSubmenu("Bouncer")
	statusItem = b.AddText("No profile running", nil, nil).Disable()
	b.AddSeparator()
	b.AddText("Switch profile…", keys.CmdOrCtrl("p"), func(*menu.CallbackData) { a.profiles() })
	b.AddText("Quick Mint 1h token (copy /init)", keys.CmdOrCtrl("m"), func(*menu.CallbackData) { go a.quickMint() })
	b.AddText("Kill switch: revoke all live tokens", nil, func(*menu.CallbackData) { go a.killSwitch() })
	return m
}

func startTray(a *actions) func() {
	go a.watch(func(text string, h desktop.Health) {
		statusItem.SetLabel(text)
		runtime.MenuUpdateApplicationMenu(a.ctx)
		title := "Bouncer Desktop"
		if h != "" {
			title += " · " + string(h)
		}
		runtime.WindowSetTitle(a.ctx, title)
	})
	return func() {}
}
