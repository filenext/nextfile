package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
)

type SMBDriver struct {
	host     string
	port     int
	username string
	password string
	domain   string
	share    string
	basePath string
}

func normalizeSMBConfig(cfg SMBConfig) SMBConfig {
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.Password = cfg.Password
	cfg.Domain = strings.TrimSpace(cfg.Domain)
	cfg.Share = normalizeSMBShare(cfg.Share)
	cfg.BasePath = normalizeSMBBasePath(cfg.BasePath)
	if cfg.Port == 0 {
		cfg.Port = 445
	}
	return cfg
}

func normalizeSMBShare(share string) string {
	share = strings.TrimSpace(share)
	share = strings.Trim(share, "\\/")
	if share == "" {
		return ""
	}
	if strings.Contains(share, `\`) {
		parts := strings.Split(share, `\`)
		for i := len(parts) - 1; i >= 0; i-- {
			if parts[i] != "" {
				return parts[i]
			}
		}
	}
	if strings.Contains(share, "/") {
		parts := strings.Split(share, "/")
		for i := len(parts) - 1; i >= 0; i-- {
			if parts[i] != "" {
				return parts[i]
			}
		}
	}
	return share
}

func normalizeSMBBasePath(base string) string {
	base = strings.TrimSpace(base)
	if base == "" || base == "/" {
		return ""
	}
	base = strings.Trim(base, `/\`)
	return strings.ReplaceAll(base, `\`, `/`)
}

func (cfg SMBConfig) validate() error {
	if cfg.Host == "" {
		return errors.New("SMB 主机未配置")
	}
	if cfg.Share == "" {
		return errors.New("SMB 共享名未配置")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return errors.New("SMB 端口无效")
	}
	return nil
}

func NewSMBDriver(cfg SMBConfig) (*SMBDriver, error) {
	cfg = normalizeSMBConfig(cfg)
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &SMBDriver{
		host:     cfg.Host,
		port:     cfg.Port,
		username: cfg.Username,
		password: cfg.Password,
		domain:   cfg.Domain,
		share:    cfg.Share,
		basePath: cfg.BasePath,
	}, nil
}

func (d *SMBDriver) dial() (*smb2.Share, func(), error) {
	addr := fmt.Sprintf("%s:%d", d.host, d.port)
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		return nil, nil, err
	}
	dialer := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     d.username,
			Password: d.password,
			Domain:   d.domain,
		},
	}
	session, err := dialer.Dial(conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	share, err := session.Mount(d.share)
	if err != nil {
		session.Logoff()
		conn.Close()
		return nil, nil, err
	}
	cleanup := func() {
		share.Umount()
		session.Logoff()
		conn.Close()
	}
	return share, cleanup, nil
}

func (d *SMBDriver) withShare(fn func(*smb2.Share) error) error {
	share, cleanup, err := d.dial()
	if err != nil {
		return err
	}
	defer cleanup()
	return fn(share)
}

func (d *SMBDriver) remotePath(virtualPath string) string {
	virtualPath = NormalizeVirtual(virtualPath)
	parts := make([]string, 0, 8)
	if d.basePath != "" {
		parts = append(parts, strings.Split(d.basePath, "/")...)
	}
	if virtualPath != "/" {
		rel := strings.TrimPrefix(virtualPath, "/")
		if rel != "" {
			parts = append(parts, strings.Split(rel, "/")...)
		}
	}
	if len(parts) == 0 {
		return "."
	}
	return strings.Join(parts, "/")
}

func (d *SMBDriver) virtualFromRemote(remote string) string {
	remote = strings.Trim(remote, `./\`)
	remote = strings.ReplaceAll(remote, `\`, `/`)
	base := d.basePath
	if base != "" {
		if remote == base {
			return "/"
		}
		prefix := base + "/"
		if strings.HasPrefix(remote, prefix) {
			remote = strings.TrimPrefix(remote, prefix)
		} else if !strings.HasPrefix(remote+"/", prefix) && remote != "" {
			return NormalizeVirtual("/" + remote)
		}
	}
	if remote == "" {
		return "/"
	}
	return NormalizeVirtual("/" + remote)
}

func (d *SMBDriver) List(dirPath string) ([]FileItem, error) {
	remote := d.remotePath(dirPath)
	var items []FileItem
	err := d.withShare(func(fs *smb2.Share) error {
		entries, err := fs.ReadDir(remote)
		if err != nil {
			return err
		}
		items = make([]FileItem, 0, len(entries))
		for _, ent := range entries {
			name := ent.Name()
			if name == "." || name == ".." {
				continue
			}
			isDir := ent.IsDir()
			vpath := JoinVirtual(dirPath, name)
			item := FileItem{
				Name:     name,
				Path:     vpath,
				Size:     ent.Size(),
				IsDir:    isDir,
				Modified: ent.ModTime().UTC(),
			}
			if !isDir {
				item.MimeType = mime.TypeByExtension(filepath.Ext(name))
			}
			items = append(items, item)
		}
		return nil
	})
	return items, err
}

func (d *SMBDriver) Mkdir(dirPath string) error {
	return d.withShare(func(fs *smb2.Share) error {
		return fs.Mkdir(d.remotePath(dirPath), 0o755)
	})
}

func (d *SMBDriver) MkdirAll(dirPath string) error {
	dirPath = NormalizeVirtual(dirPath)
	if dirPath == "/" {
		return nil
	}
	return d.withShare(func(fs *smb2.Share) error {
		return fs.MkdirAll(d.remotePath(dirPath), 0o755)
	})
}

func (d *SMBDriver) SaveFile(dirPath, filename string, data []byte) error {
	return d.SaveFileAt(JoinVirtual(dirPath, filename), data)
}

func (d *SMBDriver) SaveFileAt(virtualPath string, data []byte) error {
	return d.SaveFileStream(virtualPath, bytes.NewReader(data), int64(len(data)))
}

func (d *SMBDriver) SaveFileStream(virtualPath string, r io.Reader, size int64) error {
	remote := d.remotePath(virtualPath)
	parent := filepath.Dir(strings.ReplaceAll(remote, `\`, "/"))
	if parent != "" && parent != "." {
		_ = d.MkdirAll(d.virtualFromRemote(parent))
	}
	body := r
	if size > 0 {
		body = io.LimitReader(r, size)
	}
	return d.withShare(func(fs *smb2.Share) error {
		f, err := fs.Create(remote)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(f, body)
		return err
	})
}

func (d *SMBDriver) Delete(paths []string) error {
	return d.withShare(func(fs *smb2.Share) error {
		for _, p := range paths {
			remote := d.remotePath(p)
			info, err := fs.Stat(remote)
			if err != nil {
				if os.IsNotExist(err) {
					return ErrNotFound
				}
				return err
			}
			if info.IsDir() {
				entries, err := fs.ReadDir(remote)
				if err != nil {
					return err
				}
				if len(entries) > 0 {
					return ErrNotEmpty
				}
			}
			if err := fs.Remove(remote); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *SMBDriver) Rename(oldPath, newPath string) error {
	return d.withShare(func(fs *smb2.Share) error {
		return fs.Rename(d.remotePath(oldPath), d.remotePath(newPath))
	})
}

func (d *SMBDriver) readAll(remote string) ([]byte, *FileItem, error) {
	var data []byte
	var item *FileItem
	err := d.withShare(func(fs *smb2.Share) error {
		info, err := fs.Stat(remote)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return ErrNotFound
		}
		data, err = fs.ReadFile(remote)
		if err != nil {
			return err
		}
		vpath := d.virtualFromRemote(remote)
		item = &FileItem{
			Name:     BaseName(vpath),
			Path:     vpath,
			Size:     int64(len(data)),
			IsDir:    false,
			Modified: info.ModTime().UTC(),
			MimeType: mime.TypeByExtension(filepath.Ext(BaseName(vpath))),
		}
		return nil
	})
	return data, item, err
}

func (d *SMBDriver) Copy(srcPath, destDir string) error {
	data, _, err := d.readAll(d.remotePath(srcPath))
	if err != nil {
		return err
	}
	return d.SaveFileAt(JoinVirtual(destDir, BaseName(srcPath)), data)
}

func (d *SMBDriver) Move(srcPath, destDir string) error {
	dest := d.remotePath(JoinVirtual(destDir, BaseName(srcPath)))
	srcRemote := d.remotePath(srcPath)
	return d.withShare(func(fs *smb2.Share) error {
		return fs.Rename(srcRemote, dest)
	})
}

func (d *SMBDriver) Open(filePath string) (string, *FileItem, error) {
	return "", nil, ErrUnsupported
}

func (d *SMBDriver) ReadFile(filePath string) (io.ReadCloser, *FileItem, error) {
	data, item, err := d.readAll(d.remotePath(filePath))
	if err != nil {
		return nil, nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), item, nil
}

func (d *SMBDriver) Test() error {
	return d.withShare(func(fs *smb2.Share) error {
		_, err := fs.ReadDir(d.remotePath("/"))
		return err
	})
}
