//go:build ignore

// appicon writes Bouncer Desktop's 256x256 PNG icon (a shield-colored
// rounded square) to the path given; package-desktop.sh uses it.
package main

import (
	"image"
	"image/color"
	"image/png"
	"os"
)

func main() {
	const n, r = 256, 48
	img := image.NewRGBA(image.Rect(0, 0, n, n))
	bg := color.RGBA{0x1d, 0x2b, 0x33, 0xff}
	fg := color.RGBA{0x6e, 0xa8, 0xfe, 0xff}
	for y := range n {
		for x := range n {
			dx, dy := max(r-x, x-(n-1-r), 0), max(r-y, y-(n-1-r), 0)
			if dx*dx+dy*dy > r*r {
				continue
			}
			img.Set(x, y, bg)
			// A simple shield: a band narrowing toward the bottom.
			cx := x - n/2
			half := 70 - max(y-150, 0)*70/70
			if y > 56 && y < 220 && cx > -half && cx < half {
				img.Set(x, y, fg)
			}
		}
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		panic(err)
	}
}
