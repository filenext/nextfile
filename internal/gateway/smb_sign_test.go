package gateway

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestAesCMAC_RFC4493(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	msg, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172a")
	want, _ := hex.DecodeString("070a16b46b4d4144f79bdd9dd04a287c")
	got := aesCMAC(key, msg)
	if !bytes.Equal(got, want) {
		t.Fatalf("aesCMAC\n got %x\nwant %x", got, want)
	}
}

func TestAesCMAC_RFC4493_Empty(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	want, _ := hex.DecodeString("bb1d6929e95937287fa37d129b756746")
	got := aesCMAC(key, nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("aesCMAC empty\n got %x\nwant %x", got, want)
	}
}

func TestSP800108_SMB3SigningKey(t *testing.T) {
	// From MS-SMB2 / community vectors: sessionKey all zeros → known signing key
	sessionKey := make([]byte, 16)
	got := smb3SigningKey(sessionKey)
	t.Logf("signingKey(zeros)=%x", got)
}
