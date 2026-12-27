package reghive

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func TestToRegAndEditCopy(t *testing.T) {
	hive := writeHive(t, "ntuser.hive", runKeyHive())
	regPath := filepath.Join(t.TempDir(), "export.reg")
	code, _, errOut := run(t, "to-reg", "--out", regPath, hive, `Software\Microsoft\Windows\CurrentVersion\Run`)
	if code != cli.ExitOK {
		t.Fatalf("to-reg exit=%d err=%q", code, errOut)
	}
	regData, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	regText := string(regData)
	if len(regData) >= 2 && (regData[0] == 0xff && regData[1] == 0xfe || regData[0] == 0xfe && regData[1] == 0xff) {
		var order binary.ByteOrder = binary.LittleEndian
		if regData[0] == 0xfe {
			order = binary.BigEndian
		}
		units := make([]uint16, 0, (len(regData)-2)/2)
		for i := 2; i+1 < len(regData); i += 2 {
			units = append(units, order.Uint16(regData[i:i+2]))
		}
		regText = string(utf16.Decode(units))
	}
	if !strings.Contains(regText, "Updater") || !strings.Contains(regText, "CurrentVersion") {
		t.Fatalf("unexpected .reg output: %s", regText)
	}

	copyPath := filepath.Join(t.TempDir(), "edited.hive")
	code, _, errOut = run(t, "edit", "set", "--out", copyPath, "--name", "Added", "--type", "sz", "--data", "hello", hive, `Software\Microsoft\Windows\CurrentVersion\Run`)
	if code != cli.ExitOK {
		t.Fatalf("edit set exit=%d err=%q", code, errOut)
	}
	code, out, errOut := run(t, "get", "--json", copyPath, `Software\Microsoft\Windows\CurrentVersion\Run`, "Added")
	if code != cli.ExitOK {
		t.Fatalf("get edited exit=%d err=%q", code, errOut)
	}
	var values []model.Entity
	if err := json.Unmarshal([]byte(out), &values); err != nil || len(values) != 1 || values[0].Data["value_string"] != "hello" {
		t.Fatalf("edited values=%+v err=%v", values, err)
	}
	code, out, errOut = run(t, "get", "--json", hive, `Software\Microsoft\Windows\CurrentVersion\Run`, "Added")
	if code != cli.ExitOK || strings.Contains(out, "hello") {
		t.Fatalf("original hive was modified: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := run(t, "edit", "set", "--out", hive, "--name", "X", "--data", "y", hive, `NTUSER.DAT\Software`); code != cli.ExitError {
		t.Fatalf("in-place edit exit=%d want 1", code)
	}
}

func TestReghiveNewCommandUsage(t *testing.T) {
	for _, args := range [][]string{{"to-reg"}, {"edit"}, {"edit", "bad"}, {"edit", "set", "hive", "key"}} {
		if code, _, _ := run(t, args...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
}
