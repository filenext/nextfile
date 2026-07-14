package gateway

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/filenext/nextfile/internal/settings"
	"github.com/filenext/nextfile/internal/storage"
	"golang.org/x/net/webdav"
)

// Server 对外网关：WebDAV/FTP/SFTP/S3/SMB 走 FS+PathACL（密码或 PAT）；
// NFS 直导本地目录；SMB 使用系统用户 NTLM 鉴权。
type Server struct {
	FS *FS

	mu     sync.Mutex
	webdav *http.Server
	ftpLn  net.Listener
	sftpLn net.Listener
	s3     *http.Server
	smbLn  net.Listener
	nfsLn  net.Listener
	cancel context.CancelFunc
}

func NewServer(fs *FS) *Server {
	return &Server{FS: fs}
}

func (s *Server) Reload() {
	s.Stop()
	gw := settings.LoadGateway(s.FS.DB)
	if !gw.Enabled {
		log.Printf("gateway: disabled")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	if gw.WebDAV.Enabled {
		go s.startWebDAV(ctx, gw)
	}
	if gw.FTP.Enabled {
		go s.startFTP(ctx, gw)
	}
	if gw.SFTP.Enabled {
		go s.startSFTP(ctx, gw)
	}
	if gw.S3.Enabled {
		go s.startS3(ctx, gw)
	}
	if gw.SMB.Enabled {
		go s.startSMB(ctx, gw)
	}
	if gw.NFS.Enabled {
		go s.startNFS(ctx, gw)
	}
}

func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	if s.webdav != nil {
		_ = s.webdav.Close()
		s.webdav = nil
	}
	if s.s3 != nil {
		_ = s.s3.Close()
		s.s3 = nil
	}
	if s.ftpLn != nil {
		_ = s.ftpLn.Close()
		s.ftpLn = nil
	}
	if s.sftpLn != nil {
		_ = s.sftpLn.Close()
		s.sftpLn = nil
	}
	if s.smbLn != nil {
		_ = s.smbLn.Close()
		s.smbLn = nil
	}
	if s.nfsLn != nil {
		_ = s.nfsLn.Close()
		s.nfsLn = nil
	}
}

func listenAddr(proto settings.GatewayProtocol) string {
	host := strings.TrimSpace(proto.Listen)
	if host == "" {
		host = "0.0.0.0"
	}
	port := proto.Port
	if port <= 0 {
		port = 0
	}
	return net.JoinHostPort(host, itoa(port))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func (s *Server) startWebDAV(ctx context.Context, gw settings.Gateway) {
	addr := listenAddr(gw.WebDAV)
	sid := s.FS.DefaultStorageID()
	handler := &webdav.Handler{
		Prefix:     "/",
		FileSystem: &davFS{fs: s.FS, storageID: sid},
		LockSystem: webdav.NewMemLS(),
		Logger: func(r *http.Request, err error) {
			if err != nil {
				log.Printf("webdav: %s %s: %v", r.Method, r.URL.Path, err)
			}
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.authHTTP(r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="NextFile WebDAV"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), sessKey{}, sess)
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	srv := &http.Server{Addr: addr, Handler: mux}
	s.mu.Lock()
	s.webdav = srv
	s.mu.Unlock()
	log.Printf("gateway: WebDAV listening on %s", addr)
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("gateway: WebDAV stopped: %v", err)
	}
}

type sessKey struct{}

func sessionFrom(ctx context.Context) *Session {
	v, _ := ctx.Value(sessKey{}).(*Session)
	return v
}

// authHTTP：X-API-Key / Bearer PAT，或 Basic（密码或 PAT）。
func (s *Server) authHTTP(r *http.Request) (*Session, error) {
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return s.FS.AuthenticatePAT(key)
	}
	auth := r.Header.Get("Authorization")
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		return s.FS.AuthenticatePAT(tok)
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return nil, ErrAuth
	}
	return s.FS.AuthenticateCredential(user, pass)
}

type davFS struct {
	fs        *FS
	storageID uint
}

func (d *davFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	sess := sessionFrom(ctx)
	if sess == nil {
		return os.ErrPermission
	}
	return mapOSErr(d.fs.Mkdir(sess, d.storageID, name))
}

func (d *davFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	sess := sessionFrom(ctx)
	if sess == nil {
		return nil, os.ErrPermission
	}
	name = "/" + strings.TrimPrefix(path.Clean("/"+name), "/")
	if name == "//" {
		name = "/"
	}
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_CREATE|os.O_TRUNC) != 0 {
		// 写前鉴权，避免无权限时仍占满临时盘
		if !d.fs.CanWrite(sess, d.storageID, name) {
			return nil, os.ErrPermission
		}
		return &davWriteFile{fs: d.fs, sess: sess, storageID: d.storageID, path: name, flag: flag}, nil
	}
	item, err := d.fs.Stat(sess, d.storageID, name)
	if err != nil {
		return nil, mapOSErr(err)
	}
	if item.IsDir {
		items, err := d.fs.List(sess, d.storageID, name)
		if err != nil {
			return nil, mapOSErr(err)
		}
		return &davDir{name: name, item: item, children: items}, nil
	}
	rc, meta, err := d.fs.Read(sess, d.storageID, name)
	if err != nil {
		return nil, mapOSErr(err)
	}
	return openDavReader(rc, meta, name)
}

func (d *davFS) RemoveAll(ctx context.Context, name string) error {
	sess := sessionFrom(ctx)
	if sess == nil {
		return os.ErrPermission
	}
	return mapOSErr(d.fs.Delete(sess, d.storageID, name))
}

func (d *davFS) Rename(ctx context.Context, oldName, newName string) error {
	sess := sessionFrom(ctx)
	if sess == nil {
		return os.ErrPermission
	}
	return mapOSErr(d.fs.Rename(sess, d.storageID, oldName, newName))
}

func (d *davFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	sess := sessionFrom(ctx)
	if sess == nil {
		return nil, os.ErrPermission
	}
	item, err := d.fs.Stat(sess, d.storageID, name)
	if err != nil {
		return nil, mapOSErr(err)
	}
	return fileInfoFrom(item), nil
}

type davDir struct {
	name     string
	item     *storage.FileItem
	children []storage.FileItem
	off      int
}

func (d *davDir) Close() error                                 { return nil }
func (d *davDir) Read([]byte) (int, error)                      { return 0, os.ErrInvalid }
func (d *davDir) Seek(int64, int) (int64, error)                { return 0, os.ErrInvalid }
func (d *davDir) Write([]byte) (int, error)                     { return 0, os.ErrInvalid }
func (d *davDir) Stat() (os.FileInfo, error)                    { return fileInfoFrom(d.item), nil }
func (d *davDir) Readdir(count int) ([]os.FileInfo, error) {
	if d.off >= len(d.children) {
		if count > 0 {
			return nil, nil
		}
		return nil, nil
	}
	end := len(d.children)
	if count > 0 && d.off+count < end {
		end = d.off + count
	}
	out := make([]os.FileInfo, 0, end-d.off)
	for _, c := range d.children[d.off:end] {
		cc := c
		out = append(out, fileInfoFrom(&cc))
	}
	d.off = end
	return out, nil
}

// davStreamFile：优先复用底层 Seek；否则落临时文件，避免大文件整包进内存。
type davStreamFile struct {
	rsc     io.ReadSeekCloser
	item    *storage.FileItem
	name    string
	cleanup string // 临时文件路径，空表示不清理
}

type readSeekCloser interface {
	io.ReadCloser
	io.Seeker
}

func openDavReader(rc io.ReadCloser, meta *storage.FileItem, name string) (webdav.File, error) {
	if rsc, ok := rc.(readSeekCloser); ok {
		return &davStreamFile{rsc: rsc, item: meta, name: name}, nil
	}
	tf, err := os.CreateTemp("", "nf-dav-read-*")
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	n, copyErr := io.Copy(tf, rc)
	_ = rc.Close()
	if copyErr != nil {
		_ = tf.Close()
		_ = os.Remove(tf.Name())
		return nil, copyErr
	}
	if _, err := tf.Seek(0, io.SeekStart); err != nil {
		_ = tf.Close()
		_ = os.Remove(tf.Name())
		return nil, err
	}
	item := meta
	if item != nil && item.Size == 0 && n > 0 {
		cp := *item
		cp.Size = n
		item = &cp
	}
	return &davStreamFile{rsc: tf, item: item, name: name, cleanup: tf.Name()}, nil
}

func (f *davStreamFile) Close() error {
	err := f.rsc.Close()
	if f.cleanup != "" {
		_ = os.Remove(f.cleanup)
		f.cleanup = ""
	}
	return err
}
func (f *davStreamFile) Read(p []byte) (int, error) { return f.rsc.Read(p) }
func (f *davStreamFile) Seek(offset int64, whence int) (int64, error) {
	return f.rsc.Seek(offset, whence)
}
func (f *davStreamFile) Write([]byte) (int, error) { return 0, os.ErrInvalid }
func (f *davStreamFile) Stat() (os.FileInfo, error) {
	return fileInfoFrom(f.item), nil
}
func (f *davStreamFile) Readdir(int) ([]os.FileInfo, error) {
	return nil, os.ErrInvalid
}

type davWriteFile struct {
	fs        *FS
	sess      *Session
	storageID uint
	path      string
	flag      int
	tmp       *os.File
	size      int64
}

func (f *davWriteFile) ensureTemp() error {
	if f.tmp != nil {
		return nil
	}
	tf, err := os.CreateTemp("", "nf-dav-write-*")
	if err != nil {
		return err
	}
	f.tmp = tf
	return nil
}

func (f *davWriteFile) Close() error {
	if f.flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) == 0 {
		return nil
	}
	if f.tmp == nil {
		// 空文件
		return mapOSErr(f.fs.Write(f.sess, f.storageID, f.path, bytes.NewReader(nil), 0))
	}
	name := f.tmp.Name()
	_, _ = f.tmp.Seek(0, io.SeekStart)
	err := f.fs.Write(f.sess, f.storageID, f.path, f.tmp, f.size)
	_ = f.tmp.Close()
	_ = os.Remove(name)
	f.tmp = nil
	return mapOSErr(err)
}
func (f *davWriteFile) Read([]byte) (int, error)       { return 0, os.ErrInvalid }
func (f *davWriteFile) Seek(int64, int) (int64, error) { return 0, nil }
func (f *davWriteFile) Write(p []byte) (int, error) {
	if err := f.ensureTemp(); err != nil {
		return 0, err
	}
	n, err := f.tmp.Write(p)
	f.size += int64(n)
	return n, err
}
func (f *davWriteFile) Stat() (os.FileInfo, error) {
	return &fileInfo{name: baseName(f.path), size: f.size, mode: 0644, mod: time.Now()}, nil
}
func (f *davWriteFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }

type fileInfo struct {
	name string
	size int64
	mode os.FileMode
	mod  time.Time
}

func (f *fileInfo) Name() string       { return f.name }
func (f *fileInfo) Size() int64        { return f.size }
func (f *fileInfo) Mode() os.FileMode  { return f.mode }
func (f *fileInfo) ModTime() time.Time { return f.mod }
func (f *fileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f *fileInfo) Sys() interface{}   { return nil }

func fileInfoFrom(item *storage.FileItem) os.FileInfo {
	mode := fs.FileMode(0644)
	if item.IsDir {
		mode = fs.ModeDir | 0755
	}
	name := item.Name
	if name == "" {
		name = baseName(item.Path)
		if name == "" {
			name = "/"
		}
	}
	mod := item.Modified
	if mod.IsZero() {
		mod = time.Now()
	}
	return &fileInfo{name: name, size: item.Size, mode: mode, mod: mod}
}
