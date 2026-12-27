package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/operate/adcsops"
)

func main() {
	os.Exit(adcsops.Run(os.Args[1:], os.Stdout, os.Stderr))
}
