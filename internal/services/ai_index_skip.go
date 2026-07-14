package services

import (
	"path/filepath"
	"strings"

	"github.com/filenext/nextfile/internal/storage"
)

// 系统/资源目录：挂在本地存储根下，不应进入目录 AI 索引与问答上下文。
var aiSkipDirNames = map[string]bool{
	"avatars":  true,
	"versions": true,
	".git":     true,
	".svn":     true,
	"node_modules": true,
}

var aiSkipExts = map[string]bool{
	".svg": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".webp": true, ".ico": true, ".bmp": true, ".icns": true,
	".pkg": true, ".dmg": true, ".exe": true, ".dll": true, ".so": true,
	".dylib": true, ".zip": true, ".rar": true, ".7z": true, ".tar": true,
	".gz": true, ".bz2": true, ".xz": true, ".iso": true,
	".db": true, ".sqlite": true, ".sqlite3": true,
	".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".mkv": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
}

// ShouldSkipAIIndex reports whether a virtual path should be excluded from AI indexing.
func ShouldSkipAIIndex(filePath string) bool {
	filePath = storage.NormalizeVirtual(filePath)
	if filePath == "/" || filePath == "" {
		return false
	}
	parts := strings.Split(strings.Trim(filePath, "/"), "/")
	for _, p := range parts {
		if aiSkipDirNames[strings.ToLower(p)] {
			return true
		}
	}
	ext := strings.ToLower(filepath.Ext(filePath))
	return aiSkipExts[ext]
}
