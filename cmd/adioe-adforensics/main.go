package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/investigate/adforensics"
)

func main() {
	os.Exit(adforensics.Run(os.Args[1:], os.Stdout, os.Stderr))
}
