package capture

import "fmt"

// Limits bounds capture parsing/reassembly work so hostile inputs fail closed.
// Zero values select the corresponding default.
type Limits struct {
	MaxPackets          int
	MaxFlows            int
	MaxStreamBytes      int
	MaxReassembledBytes int64
	MaxTotalBytes       int64
	MaxEvents           int
}

// DefaultLimits returns conservative default budgets.
func DefaultLimits() Limits {
	return Limits{
		MaxPackets:          1_000_000,
		MaxFlows:            100_000,
		MaxStreamBytes:      16 * 1024 * 1024,
		MaxReassembledBytes: 128 * 1024 * 1024,
		MaxTotalBytes:       256 * 1024 * 1024,
		MaxEvents:           5_000_000,
	}
}

func (l Limits) normalized() Limits {
	d := DefaultLimits()
	if l.MaxPackets <= 0 {
		l.MaxPackets = d.MaxPackets
	}
	if l.MaxFlows <= 0 {
		l.MaxFlows = d.MaxFlows
	}
	if l.MaxStreamBytes <= 0 {
		l.MaxStreamBytes = d.MaxStreamBytes
	}
	if l.MaxReassembledBytes <= 0 {
		l.MaxReassembledBytes = d.MaxReassembledBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	if l.MaxEvents <= 0 {
		l.MaxEvents = d.MaxEvents
	}
	return l
}

// LimitError reports a capture resource limit violation.
type LimitError struct {
	Resource string
	Limit    int64
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("capture: %s limit exceeded (%d)", e.Resource, e.Limit)
}
