package services

import (
	"strings"
	"testing"

	"github.com/filenext/nextfile/internal/storage"
)

func TestShouldSkipAIIndex(t *testing.T) {
	cases := []struct {
		path string
		skip bool
	}{
		{"/avatars/defaults/agent.svg", true},
		{"/avatars", true},
		{"/docs/readme.md", false},
		{"/workflow.json", false},
		{"/nextfile.db", true},
		{"/ToDesk.pkg", true},
		{"/666166/464/联系我.docx", false},
	}
	for _, c := range cases {
		if got := ShouldSkipAIIndex(c.path); got != c.skip {
			t.Fatalf("%s: got %v want %v", c.path, got, c.skip)
		}
	}
}

func TestBuildDirListingPromptSkipsAvatars(t *testing.T) {
	items := []storage.FileItem{
		{Name: "avatars", Path: "/avatars", IsDir: true},
		{Name: "docs", Path: "/docs", IsDir: true},
		{Name: "a.json", Path: "/a.json", IsDir: false},
	}
	out := BuildDirListingPrompt("/", items)
	if strings.Contains(out, "[文件夹] avatars") {
		t.Fatalf("should skip avatars entry: %s", out)
	}
	if !strings.Contains(out, "docs") || !strings.Contains(out, "a.json") {
		t.Fatalf("missing expected entries: %s", out)
	}
	if !strings.Contains(out, "创建者=(未知)") {
		t.Fatalf("missing creator placeholder: %s", out)
	}
}
