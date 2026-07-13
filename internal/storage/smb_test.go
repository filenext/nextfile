package storage

import "testing"

func TestNormalizeSMBShare(t *testing.T) {
	if got := normalizeSMBShare(`\\nas\public`); got != "public" {
		t.Fatalf("share = %q", got)
	}
	if got := normalizeSMBShare("homes"); got != "homes" {
		t.Fatalf("share = %q", got)
	}
}

func TestNormalizeSMBBasePath(t *testing.T) {
	if got := normalizeSMBBasePath(`/docs\team`); got != "docs/team" {
		t.Fatalf("base = %q", got)
	}
	if got := normalizeSMBBasePath("/"); got != "" {
		t.Fatalf("base = %q", got)
	}
}

func TestSMBRemotePath(t *testing.T) {
	d := &SMBDriver{basePath: "shared/docs"}
	if got := d.remotePath("/"); got != "shared/docs" {
		t.Fatalf("root = %q", got)
	}
	if got := d.remotePath("/2024"); got != "shared/docs/2024" {
		t.Fatalf("nested = %q", got)
	}
	d = &SMBDriver{}
	if got := d.remotePath("/"); got != "." {
		t.Fatalf("share root = %q", got)
	}
}

func TestSMBConfigValidate(t *testing.T) {
	if err := (SMBConfig{}).validate(); err == nil {
		t.Fatal("expected host error")
	}
	if err := (SMBConfig{Host: "10.0.0.1"}).validate(); err == nil {
		t.Fatal("expected share error")
	}
	if err := (SMBConfig{Host: "10.0.0.1", Share: "public", Port: 445}).validate(); err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
}
