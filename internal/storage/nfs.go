package storage

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type NFSDriver struct {
	local *LocalDriver
	cfg   NFSConfig
}

func normalizeNFSConfig(cfg NFSConfig) NFSConfig {
	cfg.Server = strings.TrimSpace(cfg.Server)
	cfg.Export = strings.TrimSpace(cfg.Export)
	cfg.MountPoint = strings.TrimSpace(cfg.MountPoint)
	cfg.SubPath = strings.TrimSpace(cfg.SubPath)
	cfg.Options = strings.TrimSpace(cfg.Options)
	if cfg.Export != "" && !strings.HasPrefix(cfg.Export, "/") {
		cfg.Export = "/" + cfg.Export
	}
	if cfg.SubPath != "" {
		cfg.SubPath = strings.TrimPrefix(filepath.ToSlash(cfg.SubPath), "/")
	}
	if cfg.Version == 0 {
		cfg.Version = 4
	}
	return cfg
}

func (cfg NFSConfig) validate() error {
	if cfg.MountPoint == "" {
		return errors.New("NFS 挂载点不能为空")
	}
	if !filepath.IsAbs(cfg.MountPoint) {
		return errors.New("NFS 挂载点必须为绝对路径")
	}
	if cfg.Server != "" && cfg.Export == "" {
		return errors.New("NFS 导出路径不能为空")
	}
	if cfg.Export != "" && cfg.Server == "" {
		return errors.New("NFS 服务器不能为空")
	}
	version := cfg.Version
	if version == 0 {
		version = 4
	}
	if version != 3 && version != 4 {
		return errors.New("NFS 版本仅支持 3 或 4")
	}
	return nil
}

func (cfg NFSConfig) effectiveBasePath() string {
	base := cfg.MountPoint
	if cfg.SubPath != "" {
		base = filepath.Join(base, filepath.FromSlash(cfg.SubPath))
	}
	return base
}

func (cfg NFSConfig) mountSource() string {
	return cfg.Server + ":" + cfg.Export
}

func nfsMountOptions(cfg NFSConfig) string {
	opts := []string{fmt.Sprintf("vers=%d", cfg.Version)}
	if cfg.Options != "" {
		for _, part := range strings.Split(cfg.Options, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				opts = append(opts, part)
			}
		}
	}
	return strings.Join(opts, ",")
}

func isNFSSourceMounted(mountPoint, source string) bool {
	mountPoint, err := filepath.Abs(mountPoint)
	if err != nil {
		return false
	}
	out, err := exec.Command("mount").CombinedOutput()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.Contains(line, " on "+mountPoint) && !strings.HasSuffix(line, " on "+mountPoint) {
			continue
		}
		if source == "" || strings.Contains(line, source) {
			return true
		}
	}
	return false
}

func ensureNFSMounted(cfg NFSConfig) error {
	mountPoint, err := filepath.Abs(cfg.MountPoint)
	if err != nil {
		return err
	}
	cfg.MountPoint = mountPoint

	if cfg.Server == "" {
		info, err := os.Stat(mountPoint)
		if err != nil {
			return fmt.Errorf("NFS 挂载点不可用: %w", err)
		}
		if !info.IsDir() {
			return errors.New("NFS 挂载点不是目录")
		}
		return nil
	}

	source := cfg.mountSource()
	if isNFSSourceMounted(mountPoint, source) {
		return nil
	}
	if err := os.MkdirAll(mountPoint, 0o755); err != nil {
		return fmt.Errorf("创建挂载点失败: %w", err)
	}

	args := []string{"-t", "nfs", "-o", nfsMountOptions(cfg), source, mountPoint}
	cmd := exec.Command("mount", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("挂载 NFS 失败: %s", msg)
	}
	return nil
}

func NewNFSDriver(cfg NFSConfig) (*NFSDriver, error) {
	cfg = normalizeNFSConfig(cfg)
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := ensureNFSMounted(cfg); err != nil {
		return nil, err
	}
	local, err := NewLocalDriver(cfg.effectiveBasePath())
	if err != nil {
		return nil, err
	}
	return &NFSDriver{local: local, cfg: cfg}, nil
}

func (d *NFSDriver) List(dirPath string) ([]FileItem, error) {
	return d.local.List(dirPath)
}

func (d *NFSDriver) Mkdir(dirPath string) error {
	return d.local.Mkdir(dirPath)
}

func (d *NFSDriver) MkdirAll(dirPath string) error {
	return d.local.MkdirAll(dirPath)
}

func (d *NFSDriver) SaveFile(dirPath, filename string, data []byte) error {
	return d.local.SaveFile(dirPath, filename, data)
}

func (d *NFSDriver) SaveFileAt(virtualPath string, data []byte) error {
	return d.local.SaveFileAt(virtualPath, data)
}

func (d *NFSDriver) SaveFileStream(virtualPath string, r io.Reader, size int64) error {
	return d.local.SaveFileStream(virtualPath, r, size)
}

func (d *NFSDriver) Delete(paths []string) error {
	return d.local.Delete(paths)
}

func (d *NFSDriver) Rename(oldPath, newPath string) error {
	return d.local.Rename(oldPath, newPath)
}

func (d *NFSDriver) Copy(srcPath, destDir string) error {
	return d.local.Copy(srcPath, destDir)
}

func (d *NFSDriver) Move(srcPath, destDir string) error {
	return d.local.Move(srcPath, destDir)
}

func (d *NFSDriver) Open(filePath string) (string, *FileItem, error) {
	return d.local.Open(filePath)
}

func (d *NFSDriver) ReadFile(filePath string) (io.ReadCloser, *FileItem, error) {
	return d.local.ReadFile(filePath)
}

func (d *NFSDriver) Test() error {
	if err := ensureNFSMounted(d.cfg); err != nil {
		return err
	}
	return d.local.Test()
}
