package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/emulate/decoy"
)

func main() {
	os.Exit(decoy.Run(os.Args[1:], os.Stdout, os.Stderr))
}
