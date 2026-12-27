package reghive

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/Ganron007/AD-IOE/internal/adapters/offline"
	"github.com/Ganron007/AD-IOE/internal/cli"
)

func runToReg(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("to-reg", "usage: adioe-reghive to-reg [--out <file>] <hive> [key]", stderr)
	out := fs.String("out", "", "output .reg file (default stdout)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fmt.Fprintln(stderr, "error: usage: to-reg [flags] <hive> [key]")
		return cli.ExitUsage
	}
	key := ""
	if fs.NArg() == 2 {
		key = fs.Arg(1)
	}
	data, err := offline.RegistrySubtreeRegFile(fs.Arg(0), key)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *out != "" {
		if err := os.WriteFile(*out, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		fmt.Fprintf(stdout, "wrote %s\n", *out)
		return cli.ExitOK
	}
	_, _ = stdout.Write(data)
	return cli.ExitOK
}

func runEdit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: usage: adioe-reghive edit set|delete|create [flags] <hive> <key> [value] --out <copy>")
		return cli.ExitUsage
	}
	action := strings.ToLower(args[0])
	switch action {
	case "set", "delete", "create":
	default:
		fmt.Fprintf(stderr, "error: unknown edit action %q (valid: set, delete, create)\n", args[0])
		return cli.ExitUsage
	}
	fs := newFlagSet("edit "+action, "usage: adioe-reghive edit "+action+" [flags] <hive> <key> [value] --out <copy>", stderr)
	out := fs.String("out", "", "output hive copy (required; never in-place)")
	name := fs.String("name", "", "value name (set/delete-value)")
	valueType := fs.String("type", "sz", "value type: sz, expand-sz, binary, dword, qword")
	data := fs.String("data", "", "value data")
	hexData := fs.Bool("hex", false, "interpret --data as hex")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() < 2 || fs.NArg() > 3 || strings.TrimSpace(*out) == "" {
		fmt.Fprintln(stderr, "error: hive, key and --out <copy> are required")
		return cli.ExitUsage
	}
	if action == "set" && (strings.TrimSpace(*name) == "" || strings.TrimSpace(*data) == "") {
		fmt.Fprintln(stderr, "error: --name and --data are required for edit set")
		return cli.ExitUsage
	}
	hivePath, keyPath := fs.Arg(0), fs.Arg(1)
	valueName := *name
	if fs.NArg() == 3 {
		valueName = fs.Arg(2)
	}
	var regType uint32
	var raw []byte
	if action == "set" {
		var err error
		regType, raw, err = encodeEditValue(*valueType, *data, *hexData)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitUsage
		}
	}
	editAction := action
	if action == "delete" {
		if valueName != "" {
			editAction = "delete-value"
		} else {
			editAction = "delete-key"
		}
	}
	if err := offline.EditRegistryCopy(hivePath, *out, editAction, keyPath, valueName, regType, raw); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	fmt.Fprintf(stdout, "edited hive written to %s\n", *out)
	return cli.ExitOK
}

func encodeEditValue(kind, value string, isHex bool) (uint32, []byte, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "sz":
		return 1, utf16LEZ(value), nil
	case "expand-sz":
		return 2, utf16LEZ(value), nil
	case "binary":
		if !isHex {
			return 3, []byte(value), nil
		}
		b, err := hex.DecodeString(strings.TrimSpace(value))
		return 3, b, err
	case "dword":
		n, err := parseEditUint(value)
		if err != nil {
			return 0, nil, err
		}
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(n))
		return 4, b, nil
	case "qword":
		n, err := parseEditUint(value)
		if err != nil {
			return 0, nil, err
		}
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, n)
		return 11, b, nil
	default:
		return 0, nil, fmt.Errorf("unknown registry type %q", kind)
	}
}

func utf16LEZ(value string) []byte {
	units := utf16.Encode([]rune(value))
	units = append(units, 0)
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

func parseEditUint(value string) (uint64, error) {
	value = strings.TrimSpace(value)
	base := 10
	if strings.HasPrefix(strings.ToLower(value), "0x") {
		base, value = 16, value[2:]
	}
	var n uint64
	var err error
	n, err = strconv.ParseUint(value, base, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", value)
	}
	return n, nil
}
