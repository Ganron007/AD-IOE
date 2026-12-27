// Package registry is the shared operate-capability registry used by the
// adversary emulation runner. It is the only allowed cross-pack dependency
// from emulate/scenarios into operate packs.
package registry

import (
	"fmt"
	"io"
	"sort"

	"github.com/Ganron007/AD-IOE/internal/packs/operate/adcsops"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/adops"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/kerbops"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/relayops"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/winops"
)

// Entry describes one invokable operate capability.
type Entry struct {
	ID      string                                            `json:"id"`
	Summary string                                            `json:"summary"`
	Run     func(args []string, stdout, stderr io.Writer) int `json:"-"`
}

var entries = map[string]Entry{}

func register(id, summary string, fn func([]string, io.Writer, io.Writer) int) {
	entries[id] = Entry{ID: id, Summary: summary, Run: fn}
}

func init() {
	register("kerbops.gettgt", "Request a Kerberos TGT", func(a []string, out, errOut io.Writer) int {
		return kerbops.Run(append([]string{"gettgt"}, a...), out, errOut)
	})
	register("kerbops.getst", "Request a Kerberos service ticket", func(a []string, out, errOut io.Writer) int {
		return kerbops.Run(append([]string{"getst"}, a...), out, errOut)
	})
	register("kerbops.kerberoast", "Kerberoast an SPN", func(a []string, out, errOut io.Writer) int {
		return kerbops.Run(append([]string{"kerberoast"}, a...), out, errOut)
	})
	register("kerbops.asreproast", "AS-REP roast a user", func(a []string, out, errOut io.Writer) int {
		return kerbops.Run(append([]string{"asreproast"}, a...), out, errOut)
	})
	register("adops.dcsync", "Replicate AD secrets via DRSUAPI", func(a []string, out, errOut io.Writer) int {
		return adops.Run(append([]string{"dcsync"}, a...), out, errOut)
	})
	register("adops.rbcd.write", "Write an RBCD descriptor", func(a []string, out, errOut io.Writer) int {
		return adops.Run(append([]string{"rbcd", "write"}, a...), out, errOut)
	})
	register("adops.shadowcred.add", "Add a shadow credential", func(a []string, out, errOut io.Writer) int {
		return adops.Run(append([]string{"shadowcred", "add"}, a...), out, errOut)
	})
	register("adops.acl.grant", "Grant an AD ACL right", func(a []string, out, errOut io.Writer) int {
		return adops.Run(append([]string{"acl", "grant"}, a...), out, errOut)
	})
	register("adcsops.enum", "Enumerate ADCS", func(a []string, out, errOut io.Writer) int {
		return adcsops.Run(append([]string{"enum"}, a...), out, errOut)
	})
	register("adcsops.request", "Request an ADCS certificate", func(a []string, out, errOut io.Writer) int {
		return adcsops.Run(append([]string{"request"}, a...), out, errOut)
	})
	register("winops.exec.scmr", "Execute via SCMR", func(a []string, out, errOut io.Writer) int {
		return winops.Run(append([]string{"exec", "--method", "scmr"}, a...), out, errOut)
	})
	register("winops.exec.tsch", "Execute via Task Scheduler", func(a []string, out, errOut io.Writer) int {
		return winops.Run(append([]string{"exec", "--method", "tsch"}, a...), out, errOut)
	})
	register("winops.service.create", "Create a remote service", func(a []string, out, errOut io.Writer) int {
		return winops.Run(append([]string{"service", "create"}, a...), out, errOut)
	})
	register("winops.service.delete", "Delete a remote service", func(a []string, out, errOut io.Writer) int {
		return winops.Run(append([]string{"service", "delete"}, a...), out, errOut)
	})
	register("winops.task.register", "Register a scheduled task", func(a []string, out, errOut io.Writer) int {
		return winops.Run(append([]string{"task", "register"}, a...), out, errOut)
	})
	register("winops.task.delete", "Delete a scheduled task", func(a []string, out, errOut io.Writer) int {
		return winops.Run(append([]string{"task", "delete"}, a...), out, errOut)
	})
	register("adops.shadowcred.remove", "Remove a shadow credential", func(a []string, out, errOut io.Writer) int {
		return adops.Run(append([]string{"shadowcred", "remove"}, a...), out, errOut)
	})
	register("relayops.listen", "Start a capture-only SMB listener", func(a []string, out, errOut io.Writer) int {
		return relayops.Run(append([]string{"listen"}, a...), out, errOut)
	})
}

// Get returns a capability by ID.
func Get(id string) (Entry, error) {
	e, ok := entries[id]
	if !ok {
		return Entry{}, fmt.Errorf("unknown operate capability %q", id)
	}
	return e, nil
}

// List returns all registered capabilities sorted by ID.
func List() []Entry {
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
