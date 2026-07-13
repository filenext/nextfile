package storage

import "testing"

func TestNormalizeNFSConfig(t *testing.T) {
	cfg := normalizeNFSConfig(NFSConfig{
		Server:     " 192.168.1.10 ",
		Export:     "export/data",
		MountPoint: "/mnt/nfs",
		SubPath:    "/team/docs",
	})
	if cfg.Server != "192.168.1.10" {
		t.Fatalf("server = %q", cfg.Server)
	}
	if cfg.Export != "/export/data" {
		t.Fatalf("export = %q", cfg.Export)
	}
	if cfg.SubPath != "team/docs" {
		t.Fatalf("sub_path = %q", cfg.SubPath)
	}
	if cfg.Version != 4 {
		t.Fatalf("version = %d", cfg.Version)
	}
}

func TestNFSConfigValidate(t *testing.T) {
	if err := (NFSConfig{}).validate(); err == nil {
		t.Fatal("expected mount_point error")
	}
	if err := (NFSConfig{MountPoint: "relative/path"}).validate(); err == nil {
		t.Fatal("expected absolute mount_point error")
	}
	if err := (NFSConfig{MountPoint: "/mnt/nfs", Server: "10.0.0.1"}).validate(); err == nil {
		t.Fatal("expected export error")
	}
	if err := (NFSConfig{MountPoint: "/mnt/nfs", Export: "/data"}).validate(); err == nil {
		t.Fatal("expected server error")
	}
	if err := (NFSConfig{MountPoint: "/mnt/nfs"}).validate(); err != nil {
		t.Fatalf("pre-mounted config should pass: %v", err)
	}
}

func TestNFSEffectiveBasePath(t *testing.T) {
	cfg := NFSConfig{MountPoint: "/mnt/nfs", SubPath: "team/docs"}
	if got := cfg.effectiveBasePath(); got != "/mnt/nfs/team/docs" {
		t.Fatalf("base = %q", got)
	}
}
