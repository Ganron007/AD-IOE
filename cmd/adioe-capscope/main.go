package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/investigate/capscope"
)

func main() {
	os.Exit(capscope.Run(os.Args[1:], os.Stdout, os.Stderr))
}
