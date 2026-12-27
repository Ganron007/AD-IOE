package main

import (
	"os"

	"github.com/Ganron007/AD-IOE/internal/packs/utility/ticketkit"
)

func main() {
	os.Exit(ticketkit.Run(os.Args[1:], os.Stdout, os.Stderr))
}
