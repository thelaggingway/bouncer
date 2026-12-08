// Command gwctl is the credential gateway's admin CLI; see internal/ctl.
package main

import (
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/thelaggingway/bouncer/internal/ctl"
)

func main() {
	app := &ctl.App{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		app.ReadSecret = func(prompt string) (string, error) {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			return string(b), err
		}
	}
	if err := app.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gwctl:", err)
		os.Exit(1)
	}
}
