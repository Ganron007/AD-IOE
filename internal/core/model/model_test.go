package model

import "testing"

func TestSeverityOrdering(t *testing.T) {
	ordered := []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i, s := range ordered {
		if !s.Valid() {
			t.Fatalf("%q should be valid", s)
		}
		if s.Rank() != i {
			t.Fatalf("rank(%q) = %d, want %d", s, s.Rank(), i)
		}
	}
	if Severity("bogus").Valid() {
		t.Fatal("bogus severity should be invalid")
	}
	if Severity("bogus").Rank() != -1 {
		t.Fatal("bogus severity should rank -1")
	}
	if got, err := ParseSeverity(" HIGH "); err != nil || got != SeverityHigh {
		t.Fatalf("ParseSeverity(HIGH) = %q, %v", got, err)
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Fatal("expected error for unknown severity")
	}
}

func TestMutation(t *testing.T) {
	if MutationRead.IsMutating() {
		t.Fatal("read must not be mutating")
	}
	if !MutationWrite.IsMutating() || !MutationDestructive.IsMutating() {
		t.Fatal("write and destructive must be mutating")
	}
	if Mutation("").Valid() || Mutation("drop").Valid() {
		t.Fatal("unknown mutation must be invalid")
	}
}

func TestFindingRequiresEvidence(t *testing.T) {
	base := Finding{RuleID: "AD-EXP-001", Title: "Kerberoastable", Severity: SeverityHigh}
	if err := base.Validate(); err == nil {
		t.Fatal("finding without evidence must be invalid")
	}
	base.EvidenceRefs = []EvidenceRef{{ArtifactID: "art-1", Locator: "ldap:CN=x"}}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid finding rejected: %v", err)
	}
	base.EvidenceRefs = []EvidenceRef{{ArtifactID: "", Locator: "ldap:CN=x"}}
	if err := base.Validate(); err == nil {
		t.Fatal("finding with malformed evidence must be invalid")
	}
}

func TestFindingFieldValidation(t *testing.T) {
	ref := []EvidenceRef{{ArtifactID: "a", Locator: "l"}}
	cases := []Finding{
		{RuleID: "", Title: "t", Severity: SeverityHigh, EvidenceRefs: ref},
		{RuleID: "r", Title: "", Severity: SeverityHigh, EvidenceRefs: ref},
		{RuleID: "r", Title: "t", Severity: "extreme", EvidenceRefs: ref},
		{RuleID: "r", Title: "t", Severity: SeverityHigh, Confidence: "certain", EvidenceRefs: ref},
	}
	for i, f := range cases {
		if err := f.Validate(); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestEntityAndRelationValidation(t *testing.T) {
	if err := (Entity{Type: "account", Key: "S-1-5-21-1"}).Validate(); err != nil {
		t.Fatalf("valid entity rejected: %v", err)
	}
	if err := (Entity{Type: "", Key: "k"}).Validate(); err == nil {
		t.Fatal("entity without type must be invalid")
	}
	if err := (Relation{SrcType: "account", SrcKey: "a", Rel: "memberOf", DstType: "group", DstKey: "g"}).Validate(); err != nil {
		t.Fatalf("valid relation rejected: %v", err)
	}
	if err := (Relation{SrcType: "account", SrcKey: "a", Rel: "", DstType: "group", DstKey: "g"}).Validate(); err == nil {
		t.Fatal("relation without name must be invalid")
	}
}
