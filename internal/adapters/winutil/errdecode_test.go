package winutil

import "testing"

func TestDecodeNTStatus(t *testing.T) {
	got := DecodeNTStatus(0xC0000022)
	if got.Table != "ntstatus" || got.Code != 0xC0000022 {
		t.Fatalf("unexpected decode: %+v", got)
	}
	if got.Name != "NT_STATUS_ACCESS_DENIED" {
		t.Fatalf("name = %q, want NT_STATUS_ACCESS_DENIED", got.Name)
	}
	if got.Description == "" {
		t.Fatal("expected a description for NT_STATUS_ACCESS_DENIED")
	}
	unknown := DecodeNTStatus(0xDEADBEEF)
	if unknown.Name == "" || unknown.Table != "ntstatus" {
		t.Fatalf("unknown code should still have a hex name: %+v", unknown)
	}
}

func TestDecodeWin32(t *testing.T) {
	got := DecodeWin32(5)
	if got.Name != "ERROR_ACCESS_DENIED" || got.Table != "win32" || got.Code != 5 {
		t.Fatalf("unexpected decode: %+v", got)
	}
	if got.Description == "" {
		t.Fatal("expected a description for ERROR_ACCESS_DENIED")
	}
}

func TestDecodeHRESULT(t *testing.T) {
	got := DecodeHRESULT(0x80070005)
	if got.Table != "hresult" || got.Code != 0x80070005 || got.Name == "" {
		t.Fatalf("unexpected decode: %+v", got)
	}
}
