package storage

import "strings"

func cloudRemotePath(basePath, virtualPath string) string {
	virtualPath = NormalizeVirtual(virtualPath)
	if virtualPath == "/" {
		return basePath
	}
	if basePath == "/" {
		return virtualPath
	}
	return JoinVirtual(basePath, strings.TrimPrefix(virtualPath, "/"))
}

func cloudVirtualPath(basePath, remotePath string) string {
	remotePath = NormalizeVirtual(remotePath)
	if remotePath == basePath {
		return "/"
	}
	if basePath != "/" && strings.HasPrefix(remotePath, basePath+"/") {
		return NormalizeVirtual(strings.TrimPrefix(remotePath, basePath))
	}
	if basePath == "/" {
		return remotePath
	}
	return remotePath
}
