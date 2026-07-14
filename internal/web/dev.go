//go:build !release

package web

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

func distDir() string {
	dir := os.Getenv("STATIC_WEB_DIR")
	if dir == "" {
		dir = "../frontend/dist"
	}
	return dir
}

func RootFS() fs.FS {
	return os.DirFS(distDir())
}

func Assets() http.FileSystem {
	return http.Dir(filepath.Join(distDir(), "assets"))
}

func Embedded() bool { return false }
