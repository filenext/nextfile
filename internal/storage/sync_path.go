package storage

import "strings"

func MapSyncDestPath(sourceRoot, destRoot, srcPath string) string {
	return mapSyncDestPath(sourceRoot, destRoot, srcPath)
}

func mapSyncDestPath(sourceRoot, destRoot, srcPath string) string {
	sourceRoot = NormalizeVirtual(sourceRoot)
	destRoot = NormalizeVirtual(destRoot)
	srcPath = NormalizeVirtual(srcPath)
	if srcPath == sourceRoot {
		return destRoot
	}
	rel := strings.TrimPrefix(srcPath, sourceRoot)
	if rel == "" || rel == srcPath {
		rel = "/" + BaseName(srcPath)
	}
	if !strings.HasPrefix(rel, "/") {
		rel = "/" + rel
	}
	if destRoot == "/" {
		return NormalizeVirtual(rel)
	}
	return JoinVirtual(destRoot, strings.TrimPrefix(rel, "/"))
}
