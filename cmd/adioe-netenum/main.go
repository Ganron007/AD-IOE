package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/investigate/netenum"
)

func main() {
	os.Exit(netenum.Run(os.Args[1:], os.Stdout, os.Stderr))
}
