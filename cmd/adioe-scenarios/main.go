package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/emulate/scenarios"
)

func main() {
	os.Exit(scenarios.Run(os.Args[1:], os.Stdout, os.Stderr))
}
