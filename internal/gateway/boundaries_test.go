package gateway

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"github.com/studio-b12/gowebdav"
	"golang.org/x/crypto/ssh"
)

func (e *testEnv) createScopedUser(t *testing.T) (user models.User, password, patAll, patScoped string) {
	t.Helper()
	password = "scoped-pass"
	hash, err := security.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	user = models.User{
		Username: "scoped", PasswordHash: hash,
		Role: models.RoleUser, WebLoginEnabled: 1,
	}
	if err := e.DB.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	sid := e.FS.DefaultStorageID()
	mount := models.StorageMount{
		StorageID: sid, PrincipalType: "user", PrincipalID: user.ID,
		RootPath: "/", PermMask: services.PermAll,
	}
	if err := e.DB.Create(&mount).Error; err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(e.Root, "allowed"), 0o755)
	_ = os.MkdirAll(filepath.Join(e.Root, "secret"), 0o755)
	_ = os.WriteFile(filepath.Join(e.Root, "allowed", "ok.txt"), []byte("visible"), 0o644)
	_ = os.WriteFile(filepath.Join(e.Root, "secret", "no.txt"), []byte("hidden"), 0o644)

	patSvc := services.NewPATService(e.DB, services.NewPermissionService(e.DB))
	_, patAll, err = patSvc.Create(user, services.CreateTokenInput{
		Name: "all", PermMask: services.PermAll,
		Scopes: []models.TokenScope{{StorageID: sid, Path: "/"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, patScoped, err = patSvc.Create(user, services.CreateTokenInput{
		Name: "allowed-only", PermMask: services.PermAll,
		Scopes: []models.TokenScope{{StorageID: sid, Path: "/allowed"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return user, password, patAll, patScoped
}

func TestWebDAVPATAuthAndScope(t *testing.T) {
	env := newTestEnv(t)
	_, _, _, patScoped := env.createScopedUser(t)
	base := env.startWebDAV()

	// Basic: password 为 PAT
	c := gowebdav.NewClient(base, "x", patScoped)
	files, err := c.ReadDir("/allowed")
	if err != nil {
		t.Fatalf("PAT list /allowed: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("expected files under /allowed")
	}
	if _, err := c.ReadDir("/secret"); err == nil {
		t.Fatal("scoped PAT should not list /secret")
	}

	// X-API-Key
	req, _ := http.NewRequest("PROPFIND", base+"/allowed/", nil)
	req.Header.Set("X-API-Key", patScoped)
	req.Header.Set("Depth", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 207 && resp.StatusCode != 200 {
		t.Fatalf("PROPFIND status=%d", resp.StatusCode)
	}
}

func TestFTPPATAuth(t *testing.T) {
	env := newTestEnv(t)
	_, _, patAll, _ := env.createScopedUser(t)
	addr := env.startFTP()
	c, err := ftp.Dial(addr, ftp.DialWithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Quit()
	if err := c.Login("token", patAll); err != nil {
		t.Fatalf("PAT login: %v", err)
	}
	entries, err := c.List("/")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("empty list")
	}
}

func TestSFTPPATAuth(t *testing.T) {
	env := newTestEnv(t)
	_, _, patAll, _ := env.createScopedUser(t)
	addr := env.startSFTP()
	cfg := &ssh.ClientConfig{
		User:            "token",
		Auth:            []ssh.AuthMethod{ssh.Password(patAll)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	conn, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh: %v", err)
	}
	defer conn.Close()
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ReadDir("."); err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
}

func TestFTPActivePORT(t *testing.T) {
	env := newTestEnv(t)
	addr := env.startFTP()

	ctrl, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	r := newFTPReader(ctrl)
	if _, err := r.readCode(220); err != nil {
		t.Fatal(err)
	}
	writeFTP(ctrl, "USER "+env.User.Username)
	if _, err := r.readCode(331); err != nil {
		t.Fatal(err)
	}
	writeFTP(ctrl, "PASS "+env.Password)
	if _, err := r.readCode(230); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tcp := ln.Addr().(*net.TCPAddr)
	hostParts := strings.Split(tcp.IP.String(), ".")
	if len(hostParts) != 4 {
		hostParts = []string{"127", "0", "0", "1"}
	}
	p1, p2 := tcp.Port/256, tcp.Port%256
	writeFTP(ctrl, "PORT "+strings.Join(hostParts, ",")+","+itoa(p1)+","+itoa(p2))
	if _, err := r.readCode(200); err != nil {
		t.Fatal(err)
	}

	done := make(chan []byte, 1)
	go func() {
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		c, err := ln.Accept()
		if err != nil {
			done <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		done <- b
	}()

	writeFTP(ctrl, "RETR seed.txt")
	if _, err := r.readCode(150); err != nil {
		t.Fatal(err)
	}
	data := <-done
	if _, err := r.readCode(226); err != nil {
		t.Fatal(err)
	}
	if string(data) != "seed-content" {
		t.Fatalf("PORT retr = %q", data)
	}
}

func TestS3ListDirectoriesAndStreamPut(t *testing.T) {
	env := newTestEnv(t)
	_ = os.MkdirAll(filepath.Join(env.Root, "docs"), 0o755)
	_ = os.WriteFile(filepath.Join(env.Root, "docs", "a.txt"), []byte("x"), 0o644)
	base := env.startS3()
	client := &http.Client{Timeout: 5 * time.Second}

	req, _ := http.NewRequest(http.MethodGet, base+"/nextfile/?delimiter=/", nil)
	req.Header.Set("X-API-Key", env.PAT)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "CommonPrefixes") || !strings.Contains(string(body), "docs/") {
		t.Fatalf("expected CommonPrefixes docs/: %s", body)
	}

	payload := bytes.Repeat([]byte("stream-"), 1024)
	req, _ = http.NewRequest(http.MethodPut, base+"/nextfile/big-stream.bin", bytes.NewReader(payload))
	req.Header.Set("X-API-Key", env.PAT)
	req.ContentLength = int64(len(payload))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("put status=%d", resp.StatusCode)
	}
	got, err := os.ReadFile(filepath.Join(env.Root, "big-stream.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("stream put mismatch err=%v len=%d", err, len(got))
	}
}

func TestWebDAVStreamWrite(t *testing.T) {
	env := newTestEnv(t)
	base := env.startWebDAV()
	payload := bytes.Repeat([]byte("w"), 64*1024)
	// 用裸 HTTP PUT，避免 gowebdav 鉴权重试时 ContentLength/Body 不一致
	req, err := http.NewRequest(http.MethodPut, base+"/stream-dav.bin", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(env.User.Username, env.Password)
	req.ContentLength = int64(len(payload))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 201 && resp.StatusCode != 204 {
		t.Fatalf("PUT status=%d", resp.StatusCode)
	}
	got, err := os.ReadFile(filepath.Join(env.Root, "stream-dav.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("mismatch err=%v len=%d", err, len(got))
	}
}

func TestS3ListObjectsPagination(t *testing.T) {
	env := newTestEnv(t)
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
		if err := os.WriteFile(filepath.Join(env.Root, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base := env.startS3()
	client := &http.Client{Timeout: 5 * time.Second}

	req, _ := http.NewRequest(http.MethodGet, base+"/nextfile/?max-keys=2", nil)
	req.Header.Set("X-API-Key", env.PAT)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	s := string(body)
	if !strings.Contains(s, "<IsTruncated>true</IsTruncated>") {
		t.Fatalf("expected truncated: %s", s)
	}
	if !strings.Contains(s, "<MaxKeys>2</MaxKeys>") || !strings.Contains(s, "<KeyCount>2</KeyCount>") {
		t.Fatalf("expected max/key count: %s", s)
	}
	if !strings.Contains(s, "<NextMarker>") {
		t.Fatalf("expected NextMarker: %s", s)
	}
	// 取出 NextMarker
	i := strings.Index(s, "<NextMarker>")
	j := strings.Index(s, "</NextMarker>")
	marker := s[i+len("<NextMarker>") : j]

	req, _ = http.NewRequest(http.MethodGet, base+"/nextfile/?max-keys=2&marker="+url.QueryEscape(marker), nil)
	req.Header.Set("X-API-Key", env.PAT)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	s2 := string(body)
	if strings.Count(s2, "<Key>") < 1 {
		t.Fatalf("page2 empty: %s", s2)
	}
	// 第二页不应再包含第一页最后一个 key（marker 之后）
	if strings.Contains(s2, "<Key>"+marker+"</Key>") {
		t.Fatalf("page2 should start after marker %q: %s", marker, s2)
	}

	// ListObjectsV2 continuation-token
	req, _ = http.NewRequest(http.MethodGet, base+"/nextfile/?list-type=2&max-keys=1", nil)
	req.Header.Set("X-API-Key", env.PAT)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	s3body := string(body)
	if !strings.Contains(s3body, "<NextContinuationToken>") {
		t.Fatalf("expected NextContinuationToken: %s", s3body)
	}
}

func TestS3PermissionVsNotFound(t *testing.T) {
	env := newTestEnv(t)
	_, _, _, patScoped := env.createScopedUser(t)
	base := env.startS3()
	client := &http.Client{Timeout: 5 * time.Second}

	req, _ := http.NewRequest(http.MethodGet, base+"/nextfile/secret/no.txt", nil)
	req.Header.Set("X-API-Key", patScoped)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "AccessDenied") {
		t.Fatalf("scoped GET want 403 AccessDenied, got %d %s", resp.StatusCode, body)
	}

	req, _ = http.NewRequest(http.MethodGet, base+"/nextfile/allowed/missing.txt", nil)
	req.Header.Set("X-API-Key", patScoped)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "NoSuchKey") {
		t.Fatalf("missing GET want 404 NoSuchKey, got %d %s", resp.StatusCode, body)
	}
}

func TestSFTPScopeAndUnsupported(t *testing.T) {
	env := newTestEnv(t)
	_, _, _, patScoped := env.createScopedUser(t)
	addr := env.startSFTP()
	cfg := &ssh.ClientConfig{
		User:            "token",
		Auth:            []ssh.AuthMethod{ssh.Password(patScoped)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	conn, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh: %v", err)
	}
	defer conn.Close()
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if _, err := c.Open("/secret/no.txt"); err == nil {
		t.Fatal("scoped PAT should not open /secret")
	}
	f, err := c.Open("/allowed/ok.txt")
	if err != nil {
		t.Fatalf("open allowed: %v", err)
	}
	_ = f.Close()

	if err := c.Symlink("/allowed/ok.txt", "/allowed/link"); err == nil {
		t.Fatal("Symlink should be unsupported")
	}
}

func TestFTPScopePermissionDenied(t *testing.T) {
	env := newTestEnv(t)
	_, _, _, patScoped := env.createScopedUser(t)
	addr := env.startFTP()
	c, err := ftp.Dial(addr, ftp.DialWithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Quit()
	if err := c.Login("token", patScoped); err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, err := c.Retr("/secret/no.txt"); err == nil {
		t.Fatal("scoped PAT should not RETR /secret")
	}
	r, err := c.Retr("/allowed/ok.txt")
	if err != nil {
		t.Fatalf("RETR allowed: %v", err)
	}
	b, _ := io.ReadAll(r)
	_ = r.Close()
	if string(b) != "visible" {
		t.Fatalf("content=%q", b)
	}
}

func TestWebDAVWriteDeniedNoTemp(t *testing.T) {
	env := newTestEnv(t)
	_, _, _, patScoped := env.createScopedUser(t)
	base := env.startWebDAV()
	req, err := http.NewRequest(http.MethodPut, base+"/secret/blocked.bin", bytes.NewReader([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("x", patScoped)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == 200 || resp.StatusCode == 201 || resp.StatusCode == 204 {
		t.Fatalf("expected write denial, got %d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(env.Root, "secret", "blocked.bin")); err == nil {
		t.Fatal("denied write should not create file")
	}
}

func TestAuthenticateCredentialPAT(t *testing.T) {
	env := newTestEnv(t)
	sess, err := env.FS.AuthenticateCredential("ignored", env.PAT)
	if err != nil || sess.TC == nil {
		t.Fatalf("pat as password: %v sess=%v", err, sess)
	}
	sess, err = env.FS.AuthenticateCredential(env.PAT, "")
	if err != nil || sess.TC == nil {
		t.Fatalf("pat as username: %v", err)
	}
	if _, err := env.FS.AuthenticateCredential(env.User.Username, "wrong"); err != ErrAuth {
		t.Fatalf("bad password: %v", err)
	}
}

type ftpLineReader struct {
	r io.Reader
	b []byte
}

func newFTPReader(c net.Conn) *ftpLineReader {
	return &ftpLineReader{r: c}
}

func (f *ftpLineReader) readCode(want int) (string, error) {
	buf := make([]byte, 1)
	var line []byte
	for {
		_, err := f.r.Read(buf)
		if err != nil {
			return "", err
		}
		line = append(line, buf[0])
		if buf[0] == '\n' {
			s := strings.TrimSpace(string(line))
			line = nil
			if len(s) >= 3 {
				code := int(s[0]-'0')*100 + int(s[1]-'0')*10 + int(s[2]-'0')
				if code == want {
					return s, nil
				}
				if s[3] != '-' { // not multi-line continuation
					return s, &ftpCodeError{got: code, want: want, line: s}
				}
			}
		}
	}
}

type ftpCodeError struct {
	got, want int
	line      string
}

func (e *ftpCodeError) Error() string {
	return fmt.Sprintf("ftp code %d want %d: %s", e.got, e.want, e.line)
}

func writeFTP(c net.Conn, line string) {
	_, _ = c.Write([]byte(line + "\r\n"))
}
