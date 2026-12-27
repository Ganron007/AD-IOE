package offline

import (
	"testing"

	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func TestRegistryEntities(t *testing.T) {
	root := testutil.HiveKey{
		Name: "SOFTWARE",
		Subkeys: []testutil.HiveKey{
			{Name: "TestKey", Values: []testutil.HiveValue{
				{Name: "Str", Type: testutil.RegSz, Data: testutil.Sz("hello")},
				{Name: "Num", Type: testutil.RegDword, Data: testutil.U32(42)},
				{Name: "Multi", Type: testutil.RegMultiSz, Data: testutil.MultiSZ("kerberos", "msv1_0")},
			}},
		},
	}
	path := writeTempHive(t, root)
	entities, err := RegistryEntities(path, WalkOptions{ArtifactID: "art-1"})
	if err != nil {
		t.Fatalf("RegistryEntities: %v", err)
	}
	byKey := map[string]int{}
	for i, e := range entities {
		byKey[e.Key] = i
		if len(e.EvidenceRefs) != 1 || e.EvidenceRefs[0].ArtifactID != "art-1" {
			t.Fatalf("entity %s missing evidence: %+v", e.Key, e.EvidenceRefs)
		}
	}
	keyPath := `SOFTWARE\TestKey`
	if _, ok := byKey[keyPath]; !ok {
		t.Fatalf("missing key entity %q in %v", keyPath, byKey)
	}
	strIdx, ok := byKey[keyPath+"::Str"]
	if !ok {
		t.Fatal("missing Str value entity")
	}
	if entities[strIdx].Data["value_string"] != "hello" || entities[strIdx].Data["type_name"] != "REG_SZ" {
		t.Fatalf("unexpected Str entity: %+v", entities[strIdx].Data)
	}
	numIdx := byKey[keyPath+"::Num"]
	if got, ok := entities[numIdx].Data["value_dword"].(uint32); !ok || got != 42 {
		t.Fatalf("unexpected Num entity: %+v", entities[numIdx].Data)
	}
	multiIdx := byKey[keyPath+"::Multi"]
	items, ok := entities[multiIdx].Data["value_multi"].([]string)
	if !ok || len(items) != 2 || items[0] != "kerberos" {
		t.Fatalf("unexpected Multi entity: %+v", entities[multiIdx].Data)
	}
}
