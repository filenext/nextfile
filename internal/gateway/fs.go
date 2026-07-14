package gateway

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/filenext/nextfile/internal/storage"
	"gorm.io/gorm"
)

var (
	ErrAuth         = errors.New("authentication failed")
	ErrPermission   = errors.New("permission denied")
	ErrNotFound     = errors.New("not found")
	ErrUnsupported  = errors.New("unsupported")
)

// Session 一次网关会话的身份与可选 PAT 约束。
type Session struct {
	User models.User
	TC   *services.TokenConstraints
}

type FS struct {
	DB      *gorm.DB
	Manager *storage.Manager
	Perm    *services.PermissionService
	PAT     *services.PATService
}

func NewFS(db *gorm.DB, manager *storage.Manager, perm *services.PermissionService, pat *services.PATService) *FS {
	return &FS{DB: db, Manager: manager, Perm: perm, PAT: pat}
}

func (f *FS) DefaultStorageID() uint {
	gw := settings.LoadGateway(f.DB)
	if gw.DefaultStorageID > 0 {
		return gw.DefaultStorageID
	}
	var st models.Storage
	if err := f.DB.Where("enabled = ? AND driver IN ?", 1, []string{"local", ""}).
		Order("id asc").First(&st).Error; err == nil {
		return st.ID
	}
	return 1
}

func (f *FS) AuthenticatePassword(username, password string) (*Session, error) {
	username = strings.TrimSpace(username)
	var user models.User
	if err := f.DB.Where("username = ?", username).First(&user).Error; err != nil {
		return nil, ErrAuth
	}
	if user.Disabled != 0 {
		return nil, ErrAuth
	}
	if !security.VerifyPassword(password, user.PasswordHash) {
		return nil, ErrAuth
	}
	// 回填 NTLM hash，使既有用户可走 SMB 登录
	if user.NTLMHash == "" {
		nt := security.NTHash(password)
		_ = f.DB.Model(&user).Update("ntlm_hash", nt).Error
		user.NTLMHash = nt
	}
	return &Session{User: user}, nil
}

// AuthenticateNTLM 用存储的 NTLM hash 校验 NTLMv2，返回会话与 SessionBaseKey。
func (f *FS) AuthenticateNTLM(username, domain string, serverChallenge, ntResponse []byte) (*Session, []byte, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, nil, ErrAuth
	}
	var user models.User
	// Windows/macOS 可能提交 Admin / ADMIN；大小写不敏感查找
	if err := f.DB.Where("LOWER(username) = LOWER(?)", username).First(&user).Error; err != nil {
		return nil, nil, ErrAuth
	}
	if user.Disabled != 0 || user.NTLMHash == "" {
		return nil, nil, ErrAuth
	}
	key, ok := security.VerifyNTLMv2(user.NTLMHash, username, domain, serverChallenge, ntResponse)
	if !ok {
		// Windows 可能带 WORKGROUP / 主机名 / 空域，逐个尝试
		for _, d := range []string{"", "WORKGROUP", "NEXTFILE", strings.ToUpper(domain), strings.ToLower(domain)} {
			if d == domain {
				continue
			}
			if key, ok = security.VerifyNTLMv2(user.NTLMHash, username, d, serverChallenge, ntResponse); ok {
				break
			}
		}
	}
	if !ok {
		return nil, nil, ErrAuth
	}
	return &Session{User: user}, key, nil
}

func (f *FS) AuthenticatePAT(raw string) (*Session, error) {
	user, tc, err := f.PAT.Authenticate(raw)
	if err != nil {
		return nil, ErrAuth
	}
	return &Session{User: *user, TC: tc}, nil
}

// AuthenticateCredential 统一密码 / PAT：
// - password 为 nf_… → PAT
// - username 为 nf_… → PAT（password 可空）
// - 否则用户名+密码
func (f *FS) AuthenticateCredential(username, password string) (*Session, error) {
	username = strings.TrimSpace(username)
	password = strings.TrimSpace(password)
	if services.IsPAT(password) {
		return f.AuthenticatePAT(password)
	}
	if services.IsPAT(username) {
		return f.AuthenticatePAT(username)
	}
	if username == "" || password == "" {
		return nil, ErrAuth
	}
	return f.AuthenticatePassword(username, password)
}

func (f *FS) can(sess *Session, storageID uint, path string, bit int) bool {
	return f.Perm.CanWithToken(sess.User, storageID, path, bit, sess.TC)
}

// CanWrite 与 Write 使用同一判定：父目录 Create 或路径 Write。
func (f *FS) CanWrite(sess *Session, storageID uint, path string) bool {
	path = storage.NormalizeVirtual(path)
	parent := parentDir(path)
	return f.can(sess, storageID, parent, services.PermCreate) ||
		f.can(sess, storageID, path, services.PermWrite)
}

// normalizeErr 将驱动层 NotFound 统一为 gateway.ErrNotFound。
func normalizeErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, storage.ErrNotFound) || os.IsNotExist(err) {
		return ErrNotFound
	}
	return err
}

// mapOSErr 将网关错误转为 os 语义，供 WebDAV/SFTP 等适配层使用。
func mapOSErr(err error) error {
	err = normalizeErr(err)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrPermission) {
		return os.ErrPermission
	}
	if errors.Is(err, ErrNotFound) {
		return os.ErrNotExist
	}
	return err
}

func (f *FS) driver(storageID uint) (storage.Driver, error) {
	var st models.Storage
	if err := f.DB.First(&st, storageID).Error; err != nil {
		return nil, ErrNotFound
	}
	if st.Enabled == 0 {
		return nil, ErrNotFound
	}
	return f.Manager.DriverFor(&st)
}

func (f *FS) List(sess *Session, storageID uint, dirPath string) ([]storage.FileItem, error) {
	dirPath = storage.NormalizeVirtual(dirPath)
	if !f.can(sess, storageID, dirPath, services.PermList) {
		return nil, ErrPermission
	}
	d, err := f.driver(storageID)
	if err != nil {
		return nil, err
	}
	items, err := d.List(dirPath)
	if err != nil {
		return nil, normalizeErr(err)
	}
	out := make([]storage.FileItem, 0, len(items))
	for _, item := range items {
		if f.can(sess, storageID, item.Path, services.PermList) {
			out = append(out, item)
		}
	}
	return out, nil
}

func (f *FS) Stat(sess *Session, storageID uint, path string) (*storage.FileItem, error) {
	path = storage.NormalizeVirtual(path)
	if path == "/" {
		if !f.can(sess, storageID, "/", services.PermList) {
			return nil, ErrPermission
		}
		return &storage.FileItem{Name: "", Path: "/", IsDir: true}, nil
	}
	if !f.can(sess, storageID, path, services.PermList) {
		return nil, ErrPermission
	}
	d, err := f.driver(storageID)
	if err != nil {
		return nil, err
	}
	parent := parentDir(path)
	name := baseName(path)
	items, err := d.List(parent)
	if err != nil {
		return nil, normalizeErr(err)
	}
	for _, it := range items {
		if it.Name == name || storage.NormalizeVirtual(it.Path) == path {
			return &it, nil
		}
	}
	// try Open for files
	_, item, err := d.Open(path)
	if err == nil && item != nil {
		return item, nil
	}
	return nil, ErrNotFound
}

func (f *FS) Read(sess *Session, storageID uint, path string) (io.ReadCloser, *storage.FileItem, error) {
	path = storage.NormalizeVirtual(path)
	if !f.can(sess, storageID, path, services.PermRead) {
		return nil, nil, ErrPermission
	}
	d, err := f.driver(storageID)
	if err != nil {
		return nil, nil, err
	}
	rc, item, err := d.ReadFile(path)
	if err != nil {
		return nil, nil, normalizeErr(err)
	}
	return rc, item, nil
}

func (f *FS) Write(sess *Session, storageID uint, path string, r io.Reader, size int64) error {
	path = storage.NormalizeVirtual(path)
	if !f.CanWrite(sess, storageID, path) {
		return ErrPermission
	}
	d, err := f.driver(storageID)
	if err != nil {
		return err
	}
	return normalizeErr(d.SaveFileStream(path, r, size))
}

func (f *FS) Mkdir(sess *Session, storageID uint, path string) error {
	path = storage.NormalizeVirtual(path)
	if !f.can(sess, storageID, path, services.PermMkdir) {
		return ErrPermission
	}
	d, err := f.driver(storageID)
	if err != nil {
		return err
	}
	return normalizeErr(d.MkdirAll(path))
}

func (f *FS) Delete(sess *Session, storageID uint, path string) error {
	path = storage.NormalizeVirtual(path)
	if !f.can(sess, storageID, path, services.PermDelete) {
		return ErrPermission
	}
	d, err := f.driver(storageID)
	if err != nil {
		return err
	}
	return normalizeErr(d.Delete([]string{path}))
}

func (f *FS) Rename(sess *Session, storageID uint, oldPath, newPath string) error {
	oldPath = storage.NormalizeVirtual(oldPath)
	newPath = storage.NormalizeVirtual(newPath)
	if !f.can(sess, storageID, oldPath, services.PermRename) {
		return ErrPermission
	}
	if !f.can(sess, storageID, parentDir(newPath), services.PermCreate) {
		return ErrPermission
	}
	d, err := f.driver(storageID)
	if err != nil {
		return err
	}
	return normalizeErr(d.Rename(oldPath, newPath))
}

func (f *FS) ResolveExportDir(override string) (string, error) {
	resolve := func(p string) (string, error) {
		abs, err := filepath.Abs(strings.TrimSpace(p))
		if err != nil {
			return "", err
		}
		fi, err := os.Stat(abs)
		if err != nil {
			return "", err
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("%s is not a directory", abs)
		}
		return abs, nil
	}
	if o := strings.TrimSpace(override); o != "" {
		abs, err := resolve(o)
		if err != nil {
			return "", fmt.Errorf("export path %q: %w", o, err)
		}
		return abs, nil
	}
	sid := f.DefaultStorageID()
	var st models.Storage
	if err := f.DB.First(&st, sid).Error; err != nil {
		if f.Manager != nil && f.Manager.Cfg != nil && f.Manager.Cfg.StorageLocalRoot != "" {
			return resolve(f.Manager.Cfg.StorageLocalRoot)
		}
		return "", err
	}
	base, err := f.Manager.LocalBasePath(&st)
	if err != nil {
		return "", err
	}
	return resolve(base)
}

func parentDir(path string) string {
	path = storage.NormalizeVirtual(path)
	if path == "/" {
		return "/"
	}
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return "/"
	}
	return path[:i]
}

func baseName(path string) string {
	path = storage.NormalizeVirtual(path)
	if path == "/" {
		return ""
	}
	i := strings.LastIndex(path, "/")
	return path[i+1:]
}
