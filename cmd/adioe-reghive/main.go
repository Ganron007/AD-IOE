package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/investigate/reghive"
)

func main() {
	os.Exit(reghive.Run(os.Args[1:], os.Stdout, os.Stderr))
}
