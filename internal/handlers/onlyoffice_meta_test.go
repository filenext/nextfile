package handlers

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/filenext/nextfile/internal/storage"
)

type stubOfficeDriver struct {
	openErr   error
	openPath  string
	openItem  *storage.FileItem
	listItems []storage.FileItem
	listErr   error
	readData  []byte
	readItem  *storage.FileItem
	readErr   error
}

func (d *stubOfficeDriver) List(string) ([]storage.FileItem, error) {
	return d.listItems, d.listErr
}
func (d *stubOfficeDriver) Mkdir(string) error                    { return nil }
func (d *stubOfficeDriver) MkdirAll(string) error                 { return nil }
func (d *stubOfficeDriver) SaveFile(string, string, []byte) error { return nil }
func (d *stubOfficeDriver) SaveFileAt(string, []byte) error       { return nil }
func (d *stubOfficeDriver) SaveFileStream(string, io.Reader, int64) error {
	return nil
}
func (d *stubOfficeDriver) Delete([]string) error       { return nil }
func (d *stubOfficeDriver) Rename(string, string) error { return nil }
func (d *stubOfficeDriver) Copy(string, string) error   { return nil }
func (d *stubOfficeDriver) Move(string, string) error   { return nil }
func (d *stubOfficeDriver) Open(string) (string, *storage.FileItem, error) {
	return d.openPath, d.openItem, d.openErr
}
func (d *stubOfficeDriver) ReadFile(string) (io.ReadCloser, *storage.FileItem, error) {
	if d.readErr != nil {
		return nil, nil, d.readErr
	}
	return io.NopCloser(bytes.NewReader(d.readData)), d.readItem, nil
}
func (d *stubOfficeDriver) Test() error { return nil }

func TestResolveOfficeFileMetaRemoteFallback(t *testing.T) {
	mod := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	d := &stubOfficeDriver{
		openErr: storage.ErrUnsupported,
		listItems: []storage.FileItem{{
			Name:     "报告.docx",
			Path:     "/docs/报告.docx",
			Size:     1024,
			Modified: mod,
		}},
	}
	item, err := resolveOfficeFileMeta(d, "/docs/报告.docx")
	if err != nil {
		t.Fatalf("resolveOfficeFileMeta: %v", err)
	}
	if item.Size != 1024 || !item.Modified.Equal(mod) {
		t.Fatalf("unexpected meta: %+v", item)
	}
}

func TestResolveOfficeFileMetaOpenPreferred(t *testing.T) {
	mod := time.Date(2024, 7, 1, 8, 0, 0, 0, time.UTC)
	d := &stubOfficeDriver{
		openPath: "/tmp/a.docx",
		openItem: &storage.FileItem{Name: "a.docx", Path: "/a.docx", Size: 9, Modified: mod},
		listErr:  storage.ErrUnsupported,
	}
	item, err := resolveOfficeFileMeta(d, "/a.docx")
	if err != nil {
		t.Fatalf("resolveOfficeFileMeta: %v", err)
	}
	if item.Size != 9 {
		t.Fatalf("expected open result, got %+v", item)
	}
}

func TestResolveOfficeFileMetaNotFound(t *testing.T) {
	d := &stubOfficeDriver{
		openErr:   storage.ErrUnsupported,
		listItems: nil,
	}
	_, err := resolveOfficeFileMeta(d, "/missing.docx")
	if err != storage.ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
