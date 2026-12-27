package main

import (
	"os"

	workspacecmd "github.com/Ganron007/AD-IOE/internal/packs/utility/workspace"
)

func main() {
	os.Exit(workspacecmd.Run(os.Args[1:], os.Stdout, os.Stderr))
}
