package services

import (
	"testing"

	"github.com/filenext/nextfile/internal/models"
)

func TestPathInScope(t *testing.T) {
	scopes := []models.TokenScope{{StorageID: 1, Path: "/a"}}
	if !PathInScope(scopes, 1, "/a") {
		t.Fatal("root of scope")
	}
	if !PathInScope(scopes, 1, "/a/b") {
		t.Fatal("child of scope")
	}
	if PathInScope(scopes, 1, "/b") {
		t.Fatal("outside scope")
	}
	if PathInScope(scopes, 2, "/a") {
		t.Fatal("wrong storage")
	}
	if !PathInScope(nil, 1, "/anything") {
		t.Fatal("empty scopes means all")
	}
}

func TestIsPAT(t *testing.T) {
	if !IsPAT("nf_abc") {
		t.Fatal("expected pat")
	}
	if IsPAT("eyJhbGciOi") {
		t.Fatal("jwt should not be pat")
	}
}
