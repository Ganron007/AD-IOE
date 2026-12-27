package cli

import (
	"flag"
	"strings"
)

// StringList is a repeatable string flag value.
type StringList []string

// String implements flag.Value.
func (s *StringList) String() string {
	if s == nil {
		return ""
	}
	return strings.Join(*s, ",")
}

// Set implements flag.Value by appending v.
func (s *StringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type stringValue struct{ p *string }

func (v stringValue) String() string {
	if v.p == nil {
		return ""
	}
	return *v.p
}

func (v stringValue) Set(s string) error {
	*v.p = s
	return nil
}

// stringAlias registers name as an alias for *p. The Go flag package already
// accepts both -name and --name for a registered name.
func stringAlias(fs *flag.FlagSet, name, usage string, p *string) {
	fs.Var(stringValue{p: p}, name, usage)
}

// boolAlias registers name and an alias pointing at the same bool.
func boolAlias(fs *flag.FlagSet, name, usage string, p *bool) {
	fs.BoolVar(p, name, false, usage)
}
