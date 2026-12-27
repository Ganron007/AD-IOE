package winutil

import (
	"fmt"

	"github.com/TheManticoreProject/Manticore/windows/errors/hresult"
	"github.com/TheManticoreProject/Manticore/windows/errors/nt_status"
	"github.com/TheManticoreProject/Manticore/windows/errors/win32"
)

// DecodedError is a decoded Windows status code from one of the MS-ERREF
// tables. Table is "ntstatus", "hresult" or "win32".
type DecodedError struct {
	Table       string `json:"table"`
	Code        uint32 `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// DecodeNTStatus decodes an NTSTATUS value using Manticore's nt_status table.
func DecodeNTStatus(code uint32) DecodedError {
	out := DecodedError{Table: "ntstatus", Code: code, Name: fmt.Sprintf("0x%08X", code)}
	if entry, ok := nt_status.Lookup(nt_status.NT_STATUS(code)); ok {
		out.Name = entry.Name
		out.Description = entry.Description
	}
	return out
}

// DecodeHRESULT decodes an HRESULT value using Manticore's hresult table.
func DecodeHRESULT(code uint32) DecodedError {
	out := DecodedError{Table: "hresult", Code: code, Name: fmt.Sprintf("0x%08X", code)}
	if entry, ok := hresult.Lookup(hresult.HRESULT(code)); ok {
		out.Name = entry.Name
		out.Description = entry.Description
	}
	return out
}

// DecodeWin32 decodes a Win32 error code using Manticore's win32 table.
func DecodeWin32(code uint32) DecodedError {
	out := DecodedError{Table: "win32", Code: code, Name: fmt.Sprintf("0x%08X", code)}
	if entry, ok := win32.Lookup(win32.WIN32_ERROR(code)); ok {
		out.Name = entry.Name
		out.Description = entry.Description
	}
	return out
}
