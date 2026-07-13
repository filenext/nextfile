package storage

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestBaiduPathMapping(t *testing.T) {
	tests := []struct {
		base     string
		virtual  string
		remote   string
		backVirt string
	}{
		{"/", "/", "/", "/"},
		{"/", "/docs/a.txt", "/docs/a.txt", "/docs/a.txt"},
		{"/apps/myapp", "/", "/apps/myapp", "/"},
		{"/apps/myapp", "/data", "/apps/myapp/data", "/data"},
		{"/apps/myapp", "/data/file.txt", "/apps/myapp/data/file.txt", "/data/file.txt"},
	}
	for _, tc := range tests {
		gotRemote := baiduRemotePath(tc.base, tc.virtual)
		if gotRemote != tc.remote {
			t.Fatalf("remote base=%q virtual=%q: got %q want %q", tc.base, tc.virtual, gotRemote, tc.remote)
		}
		gotVirtual := baiduVirtualPath(tc.base, tc.remote)
		if gotVirtual != tc.backVirt {
			t.Fatalf("virtual base=%q remote=%q: got %q want %q", tc.base, tc.remote, gotVirtual, tc.backVirt)
		}
	}
}

func TestBaiduEncodePath(t *testing.T) {
	got := baiduEncodePath("/apps/myapp/文档/test.txt")
	if !strings.Contains(got, "%2Fapps%2F") {
		t.Fatalf("expected encoded slashes, got %q", got)
	}
	if strings.Contains(got, "/apps/") {
		t.Fatalf("slashes should be encoded, got %q", got)
	}
}

func TestBaiduEntryFSID(t *testing.T) {
	var entry baiduPanEntry
	if err := json.Unmarshal([]byte(`{"fsid":12345,"server_filename":"a.txt"}`), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.getFSID() != 12345 {
		t.Fatalf("fsid alt = %d", entry.getFSID())
	}
	if err := json.Unmarshal([]byte(`{"fs_id":67890,"server_filename":"b.txt"}`), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.getFSID() != 67890 {
		t.Fatalf("fs_id = %d", entry.getFSID())
	}
}

func TestBaiduNormalizeSharePeriod(t *testing.T) {
	if got := baiduNormalizeSharePeriod(3); got != 7 {
		t.Fatalf("expected 7 got %d", got)
	}
	if got := baiduNormalizeSharePeriod(15); got != 30 {
		t.Fatalf("expected 30 got %d", got)
	}
}

func TestBaiduErrExists(t *testing.T) {
	for _, errno := range []int{-8, 10, 31190} {
		if !errors.Is(baiduErr(errno), ErrExists) {
			t.Fatalf("errno %d should map to ErrExists", errno)
		}
	}
	if !errors.Is(baiduErr(-9), ErrNotFound) {
		t.Fatal("errno -9 should map to ErrNotFound")
	}
}

func TestBaiduHasShareScope(t *testing.T) {
	if !baiduHasShareScope("basic netdisk share") {
		t.Fatal("expected share scope")
	}
	if baiduHasShareScope("basic netdisk") {
		t.Fatal("expected no share scope")
	}
}

func TestBaiduNormalizeUploadHost(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", "https://d.pcs.baidu.com"},
		{"c.pcs.baidu.com", "https://c.pcs.baidu.com"},
		{"https://xad0-cu.pcs.baidu.com", "https://xad0-cu.pcs.baidu.com"},
		{"http://c7.pcs.baidu.com", "https://c7.pcs.baidu.com"},
		{"https://d.pcs.baidu.com/rest/2.0/pcs/superfile2", "https://d.pcs.baidu.com"},
	}
	for _, tc := range tests {
		if got := baiduNormalizeUploadHost(tc.in); got != tc.want {
			t.Fatalf("normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSplitBaiduChunks(t *testing.T) {
	small := []byte("hello")
	chunks := splitBaiduChunks(small)
	if len(chunks) != 1 || string(chunks[0]) != "hello" {
		t.Fatalf("unexpected small chunks: %d", len(chunks))
	}
	large := make([]byte, baiduPanChunkSize+1)
	chunks = splitBaiduChunks(large)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(chunks))
	}
	if len(chunks[0]) != baiduPanChunkSize || len(chunks[1]) != 1 {
		t.Fatalf("unexpected chunk sizes: %d %d", len(chunks[0]), len(chunks[1]))
	}
}
