package storage

import "testing"

func TestMapSyncDestPath(t *testing.T) {
	tests := []struct {
		srcRoot, dstRoot, srcPath, want string
	}{
		{"/docs", "/backup", "/docs", "/backup"},
		{"/docs", "/backup", "/docs/a.txt", "/backup/a.txt"},
		{"/", "/cloud", "/file.txt", "/cloud/file.txt"},
		{"/data", "/apps/app/backup", "/data/x/y", "/apps/app/backup/x/y"},
	}
	for _, tc := range tests {
		got := MapSyncDestPath(tc.srcRoot, tc.dstRoot, tc.srcPath)
		if got != tc.want {
			t.Fatalf("MapSyncDestPath(%q,%q,%q)=%q want %q", tc.srcRoot, tc.dstRoot, tc.srcPath, got, tc.want)
		}
	}
}
