//go:build desktop && !darwin

package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	goruntime "runtime"

	"github.com/energye/systray"
	"github.com/wailsapp/wails/v2/pkg/menu"

	"github.com/thelaggingway/bouncer/internal/desktop"
)

// appMenu: Linux and Windows use the system tray instead of a window menu.
func appMenu(*actions) *menu.Menu { return nil }

// startTray shows the tray icon (StatusNotifierItem on Linux, the
// notification area on Windows) and keeps its health dot current.
func startTray(a *actions) func() {
	start, end := systray.RunWithExternalLoop(func() {
		systray.SetTitle("Bouncer")
		systray.SetTooltip("Bouncer Desktop")
		systray.SetIcon(dot(healthColor("")))
		status := systray.AddMenuItem("No profile running", "")
		status.Disable()
		systray.AddSeparator()
		systray.AddMenuItem("Open window", "").Click(a.open)
		systray.AddMenuItem("Switch profile…", "").Click(a.profiles)
		systray.AddMenuItem("Quick Mint 1h token (copy /init)", "Mint for this profile's favorite folder").Click(a.quickMint)
		systray.AddMenuItem("Kill switch: revoke all live tokens", "").Click(a.killSwitch)
		systray.AddSeparator()
		systray.AddMenuItem("Quit", "").Click(a.quit)
		go func() {
			last := desktop.Health("none")
			a.watch(func(text string, h desktop.Health) {
				status.SetTitle(text)
				systray.SetTooltip("Bouncer: " + text)
				if h != last {
					systray.SetIcon(dot(healthColor(h)))
					last = h
				}
			})
		}()
	}, func() {})
	start()
	return end
}

func healthColor(h desktop.Health) color.RGBA {
	switch h {
	case desktop.HealthOK:
		return color.RGBA{0x2e, 0xa0, 0x43, 0xff}
	case desktop.HealthDegraded:
		return color.RGBA{0xe3, 0xa0, 0x08, 0xff}
	case desktop.HealthAlarm, desktop.HealthOffline:
		return color.RGBA{0xd1, 0x24, 0x2f, 0xff}
	}
	return color.RGBA{0x8a, 0x8a, 0x8a, 0xff}
}

// dot draws the tray icon: a filled circle. Windows wants ICO, which may
// hold a PNG.
func dot(c color.RGBA) []byte {
	const n = 32
	img := image.NewRGBA(image.Rect(0, 0, n, n))
	for y := range n {
		for x := range n {
			dx, dy := float64(x)-15.5, float64(y)-15.5
			if dx*dx+dy*dy <= 13*13 {
				img.Set(x, y, c)
			}
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	if goruntime.GOOS != "windows" {
		return buf.Bytes()
	}
	var ico bytes.Buffer
	binary.Write(&ico, binary.LittleEndian, []uint16{0, 1, 1})
	ico.Write([]byte{n, n, 0, 0})
	binary.Write(&ico, binary.LittleEndian, []uint16{1, 32})
	binary.Write(&ico, binary.LittleEndian, []uint32{uint32(buf.Len()), 22})
	ico.Write(buf.Bytes())
	return ico.Bytes()
}
