package storage

import "testing"

func TestResolveUnderVirtual(t *testing.T) {
	root := "/docs/share"
	got, err := ResolveUnderVirtual(root, "")
	if err != nil || got != root {
		t.Fatalf("empty rel: got %q err=%v", got, err)
	}
	got, err = ResolveUnderVirtual(root, "a/b")
	if err != nil || got != "/docs/share/a/b" {
		t.Fatalf("rel path: got %q err=%v", got, err)
	}
	got, err = ResolveUnderVirtual(root, "/docs/share/a")
	if err != nil || got != "/docs/share/a" {
		t.Fatalf("abs under root: got %q err=%v", got, err)
	}
	if _, err = ResolveUnderVirtual(root, "../etc"); err == nil {
		t.Fatal("expected traversal error for ../etc")
	}
	if _, err = ResolveUnderVirtual(root, "/other"); err == nil {
		t.Fatal("expected traversal error for /other")
	}
}

func TestIsUnderVirtual(t *testing.T) {
	if !IsUnderVirtual("/a", "/a") {
		t.Fatal("root equals target")
	}
	if !IsUnderVirtual("/a", "/a/b") {
		t.Fatal("child should be under")
	}
	if IsUnderVirtual("/a", "/ab") {
		t.Fatal("prefix sibling must not match")
	}
}
