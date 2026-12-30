package epm

import (
	"strings"
	"testing"
	"time"
)

func TestResolveTCPRejectsInvalidUUIDBeforeNetwork(t *testing.T) {
	if _, err := ResolveTCP("127.0.0.1", EndpointMapperPort, "not-a-uuid", 1, 0, time.Second); err == nil || !strings.Contains(err.Error(), "invalid interface UUID") {
		t.Fatalf("invalid UUID error = %v", err)
	}
}
