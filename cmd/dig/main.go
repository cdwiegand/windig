// Command dig is a DiG-compatible DNS lookup utility for Windows.
package main

import (
	"os"

	"github.com/cdwiegand/windig/internal/dig"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(dig.Main(os.Args[1:], dig.DefaultEnv(version)))
}
