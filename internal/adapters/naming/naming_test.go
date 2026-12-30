package naming

import (
	"net"
	"strings"
	"testing"
)

func TestLLMNRRequiresBindAddressAndNames(t *testing.T) {
	if _, err := StartLLMNR(net.ParseIP("127.0.0.1"), nil, []string{"printer"}, nil); err == nil || !strings.Contains(err.Error(), "bind address") {
		t.Fatalf("missing bind address error = %v", err)
	}
	if _, err := StartLLMNR(net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1"), nil, nil); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("empty name list error = %v", err)
	}
}

func TestNBNSRequiresNames(t *testing.T) {
	if _, err := StartNBNS("127.0.0.1:137", net.ParseIP("127.0.0.1"), nil, nil); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("empty name list error = %v", err)
	}
}
