package fileparser_test

import (
	"strings"
	"testing"

	"github.com/filenext/nextfile/internal/services/fileparser"
)

func TestExtractPlainText(t *testing.T) {
	content, err := fileparser.Extract("readme.md", []byte("# Hello\n\nWorld"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content, "Hello") {
		t.Fatalf("expected Hello in %q", content)
	}
}

func TestExtractDocx(t *testing.T) {
	// minimal invalid docx should error
	_, err := fileparser.Extract("test.docx", []byte("not a zip"))
	if err == nil {
		t.Fatal("expected error for invalid docx")
	}
}

func TestExtractUnsupported(t *testing.T) {
	_, err := fileparser.Extract("image.png", []byte{0x89, 0x50, 0x4e, 0x47})
	if err == nil {
		t.Fatal("expected error for png")
	}
}
