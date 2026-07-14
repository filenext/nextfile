package security

import (
	"encoding/hex"
	"testing"
)

func TestNTHashAndNTLMv2(t *testing.T) {
	nt := NTHash("Password")
	if len(nt) != 32 {
		t.Fatalf("nt hash len=%d", len(nt))
	}
	raw, _ := hex.DecodeString(nt)
	if len(raw) != 16 {
		t.Fatal("decode")
	}
	// Known vector: empty password NT hash
	empty := NTHash("")
	if empty != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Fatalf("empty nt hash=%s", empty)
	}
}
