package rules

import (
	"testing"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func activity(key string, data map[string]any) model.Entity {
	return model.Entity{Type: "activity_event", Key: key, Name: key, Data: data, EvidenceRefs: ev(key)}
}

func TestActivityRules(t *testing.T) {
	cases := []struct {
		name, rule string
		entity     model.Entity
		want       int
	}{
		{"dcsync drsuapi", "ACT-001", activity("a1", map[string]any{"protocol": "dcerpc", "interface_uuid": "e3514235-4b06-11d1-ab04-00c04fc2dcd2", "opnum": uint32(3)}), 1},
		{"service create", "ACT-002", activity("a2", map[string]any{"protocol": "dcerpc", "interface_uuid": "367abb81-9844-35f1-ad32-98f038001003", "opnum": uint32(12)}), 1},
		{"service benign", "ACT-002", activity("a2b", map[string]any{"protocol": "dcerpc", "interface_uuid": "367abb81-9844-35f1-ad32-98f038001003", "opnum": uint32(0)}), 0},
		{"task register", "ACT-003", activity("a3", map[string]any{"protocol": "dcerpc", "interface_uuid": "86d35949-83c9-4044-b424-db363231fd0c", "opnum": uint32(1)}), 1},
		{"smb admin share", "ACT-004", activity("a4", map[string]any{"protocol": "smb2", "type": "write", "share": "C$"}), 1},
		{"ntlm relay", "ACT-005", activity("a5", map[string]any{"protocol": "ntlm", "type": "authenticate", "relayed": true}), 1},
		{"llmnr single legitimate answer", "ACT-006", activity("a6", map[string]any{"protocol": "llmnr", "answers": uint32(1), "response": true, "name": "host", "transaction_id": uint16(7), "source": "10.0.0.10", "answer_ips": []string{"10.0.0.10"}}), 0},
		{"llmnr poisoned flag", "ACT-006", activity("a6p", map[string]any{"protocol": "llmnr", "poisoned": true, "answers": uint32(1)}), 1},
		{"kerberos issued rc4 ticket", "ACT-007", activity("a7", map[string]any{"protocol": "kerberos", "ticket_etype": 23}), 1},
		{"kerberos offered rc4 only ignored", "ACT-007", activity("a7b", map[string]any{"protocol": "kerberos", "type": "as_req", "etype": []any{float64(18), float64(23)}}), 0},
		{"kerberos issued aes ticket", "ACT-007", activity("a7c", map[string]any{"protocol": "kerberos", "type": "as_rep", "ticket_etype": 18}), 0},
		{"registry set", "ACT-008", activity("a8", map[string]any{"protocol": "dcerpc", "interface_uuid": "338cd001-2244-31f1-aaaa-900038001003", "opnum": uint32(22)}), 1},
		{"eventlog clear", "ACT-009", activity("a9", map[string]any{"protocol": "eventlog", "summary": "clear event log"}), 1},
		{"MS-EVEN6 clear log opnum 6", "ACT-009", activity("a9b", map[string]any{"protocol": "dcerpc", "interface_uuid": "f6beaff7-1e19-4fbb-9f8f-b89e2018337c", "opnum": uint32(6)}), 1},
		{"MS-EVEN6 benign opnum", "ACT-009", activity("a9c", map[string]any{"protocol": "dcerpc", "interface_uuid": "f6beaff7-1e19-4fbb-9f8f-b89e2018337c", "opnum": uint32(4)}), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evalRule(t, tc.rule, []model.Entity{tc.entity}); len(got) != tc.want {
				t.Fatalf("%s got %d want %d: %+v", tc.rule, len(got), tc.want, got)
			}
		})
	}
}

func TestACT006CorrelatesConflictingResponses(t *testing.T) {
	legit := activity("r1", map[string]any{
		"protocol": "llmnr", "answers": uint32(1), "response": true,
		"name": "fileserver", "transaction_id": uint16(0x4242),
		"source": "10.0.0.10", "answer_ips": []string{"10.0.0.10"},
	})
	if got := evalRule(t, "ACT-006", []model.Entity{legit}); len(got) != 0 {
		t.Fatalf("single legitimate response triggered ACT-006: %+v", got)
	}
	poison := activity("r2", map[string]any{
		"protocol": "llmnr", "answers": uint32(1), "response": true,
		"name": "fileserver", "transaction_id": uint16(0x4242),
		"source": "10.0.0.66", "answer_ips": []string{"10.0.0.66"},
	})
	got := evalRule(t, "ACT-006", []model.Entity{legit, poison})
	if len(got) != 1 {
		t.Fatalf("conflicting responses got %d findings want 1: %+v", len(got), got)
	}
	if got[0].Details["name"] != "fileserver" || got[0].Details["responses"] != 2 {
		t.Fatalf("conflict details = %+v", got[0].Details)
	}
}
