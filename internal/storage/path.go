package storage

import (
	"errors"
	"path"
	"strings"
)

var ErrPathTraversal = errors.New("非法路径")
var ErrNotFound = errors.New("文件不存在")
var ErrExists = errors.New("同名项已存在")
var ErrNotEmpty = errors.New("目录非空")
var ErrUnsupported = errors.New("不支持的存储驱动")

func NormalizeVirtual(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	clean := path.Clean(p)
	if clean == "." {
		return "/"
	}
	return clean
}

func JoinVirtual(base, name string) string {
	name = strings.Trim(name, "/")
	if name == "" {
		return NormalizeVirtual(base)
	}
	return NormalizeVirtual(base + "/" + name)
}

func ParentVirtual(p string) string {
	p = NormalizeVirtual(p)
	if p == "/" {
		return "/"
	}
	return path.Dir(p)
}

func BaseName(p string) string {
	return path.Base(NormalizeVirtual(p))
}

func AncestorsVirtual(p string) []string {
	p = NormalizeVirtual(p)
	if p == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	dirs := make([]string, 0, len(parts))
	cur := ""
	for _, part := range parts {
		cur += "/" + part
		dirs = append(dirs, cur)
	}
	return dirs
}

// IsUnderVirtual 判断 target 是否位于 root 之下（含 root 自身）。
func IsUnderVirtual(root, target string) bool {
	root = NormalizeVirtual(root)
	target = NormalizeVirtual(target)
	if root == "/" {
		return true
	}
	return target == root || strings.HasPrefix(target, root+"/")
}

// RelVirtual 返回 target 相对 root 的路径；target 不在 root 下时返回 ErrPathTraversal。
func RelVirtual(root, target string) (string, error) {
	root = NormalizeVirtual(root)
	target = NormalizeVirtual(target)
	if !IsUnderVirtual(root, target) {
		return "", ErrPathTraversal
	}
	if target == root {
		return "", nil
	}
	return strings.TrimPrefix(target, root+"/"), nil
}

// ResolveUnderVirtual 将相对路径解析到 root 下的绝对虚拟路径，并拒绝越界。
func ResolveUnderVirtual(root, rel string) (string, error) {
	root = NormalizeVirtual(root)
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." || rel == "/" {
		return root, nil
	}
	if strings.HasPrefix(rel, "/") {
		target := NormalizeVirtual(rel)
		if !IsUnderVirtual(root, target) {
			return "", ErrPathTraversal
		}
		return target, nil
	}
	rel = strings.Trim(rel, "/")
	if rel == "" || rel == "." {
		return root, nil
	}
	target := JoinVirtual(root, rel)
	if !IsUnderVirtual(root, target) {
		return "", ErrPathTraversal
	}
	return target, nil
}
