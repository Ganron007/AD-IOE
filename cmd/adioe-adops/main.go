package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/operate/adops"
)

func main() {
	os.Exit(adops.Run(os.Args[1:], os.Stdout, os.Stderr))
}
