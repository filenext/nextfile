//go:build release

package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed all:dist
var dist embed.FS

func RootFS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic("web embed root: " + err.Error())
	}
	return sub
}

func Assets() http.FileSystem {
	sub, err := fs.Sub(dist, "dist/assets")
	if err != nil {
		panic("web embed assets: " + err.Error())
	}
	return http.FS(sub)
}

func Embedded() bool { return true }
