package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/operate/relayops"
)

func main() {
	os.Exit(relayops.Run(os.Args[1:], os.Stdout, os.Stderr))
}
