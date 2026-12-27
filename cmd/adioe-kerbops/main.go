package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/operate/kerbops"
)

func main() {
	os.Exit(kerbops.Run(os.Args[1:], os.Stdout, os.Stderr))
}
