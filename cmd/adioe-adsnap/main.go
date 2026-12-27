package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/investigate/adsnap"
)

func main() {
	os.Exit(adsnap.Run(os.Args[1:], os.Stdout, os.Stderr))
}
