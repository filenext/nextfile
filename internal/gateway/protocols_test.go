package gateway

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"github.com/studio-b12/gowebdav"
	nfsclient "github.com/willscott/go-nfs-client/nfs"
	"github.com/willscott/go-nfs-client/nfs/rpc"
	"golang.org/x/crypto/ssh"
)

func TestWebDAVBasicOps(t *testing.T) {
	env := newTestEnv(t)
	base := env.startWebDAV()
	c := gowebdav.NewClient(base, env.User.Username, env.Password)
	c.SetTimeout(5 * time.Second)

	files, err := c.ReadDir("/")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	names := map[string]bool{}
	for _, f := range files {
		names[f.Name()] = true
	}
	if !names["seed.txt"] {
		t.Fatalf("missing seed.txt in %v", names)
	}

	data, err := c.Read("/seed.txt")
	if err != nil || string(data) != "seed-content" {
		t.Fatalf("download = %q err=%v", data, err)
	}

	if err := c.Write("/upload-dav.bin", []byte("dav-upload"), 0o644); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(env.Root, "upload-dav.bin"))
	if err != nil || string(got) != "dav-upload" {
		t.Fatalf("disk upload = %q err=%v", got, err)
	}

	if err := c.Mkdir("/dav-dir", 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := c.Write("/dav-dir/nested.txt", []byte("nested"), 0o644); err != nil {
		t.Fatalf("nested write: %v", err)
	}
	if err := c.Rename("/dav-dir/nested.txt", "/dav-dir/renamed.txt", false); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := c.Remove("/dav-dir/renamed.txt"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

func TestFTPBasicOps(t *testing.T) {
	env := newTestEnv(t)
	addr := env.startFTP()
	c, err := ftp.Dial(addr, ftp.DialWithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Quit()
	if err := c.Login(env.User.Username, env.Password); err != nil {
		t.Fatalf("Login: %v", err)
	}

	entries, err := c.List("/")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Name == "seed.txt" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("seed.txt missing: %+v", entries)
	}

	r, err := c.Retr("seed.txt")
	if err != nil {
		t.Fatalf("Retr: %v", err)
	}
	data, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || string(data) != "seed-content" {
		t.Fatalf("download = %q err=%v", data, err)
	}

	if err := c.Stor("upload-ftp.bin", bytes.NewReader([]byte("ftp-upload"))); err != nil {
		t.Fatalf("Stor: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(env.Root, "upload-ftp.bin"))
	if err != nil || string(got) != "ftp-upload" {
		t.Fatalf("disk = %q err=%v", got, err)
	}

	if err := c.MakeDir("ftp-dir"); err != nil {
		t.Fatalf("MakeDir: %v", err)
	}
	if err := c.Stor("ftp-dir/nested.txt", bytes.NewReader([]byte("n"))); err != nil {
		t.Fatalf("nested stor: %v", err)
	}
	if err := c.Rename("ftp-dir/nested.txt", "ftp-dir/renamed.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := c.Delete("ftp-dir/renamed.txt"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestSFTPBasicOps(t *testing.T) {
	env := newTestEnv(t)
	addr := env.startSFTP()
	cfg := &ssh.ClientConfig{
		User:            env.User.Username,
		Auth:            []ssh.AuthMethod{ssh.Password(env.Password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	conn, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	defer conn.Close()
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatalf("sftp: %v", err)
	}
	defer c.Close()

	entries, err := c.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Name() == "seed.txt" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("seed.txt missing")
	}

	f, err := c.Open("seed.txt")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "seed-content" {
		t.Fatalf("download = %q err=%v", data, err)
	}

	wf, err := c.Create("upload-sftp.bin")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := wf.Write([]byte("sftp-upload")); err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	if err := wf.Close(); err != nil {
		t.Fatalf("Close write: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(env.Root, "upload-sftp.bin"))
	if err != nil || string(got) != "sftp-upload" {
		t.Fatalf("disk = %q err=%v", got, err)
	}

	if err := c.Mkdir("sftp-dir"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	nf, err := c.Create("sftp-dir/nested.txt")
	if err != nil {
		t.Fatalf("nested create: %v", err)
	}
	_, _ = nf.Write([]byte("n"))
	_ = nf.Close()
	if err := c.Rename("sftp-dir/nested.txt", "sftp-dir/renamed.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := c.Remove("sftp-dir/renamed.txt"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

func TestS3BasicOps(t *testing.T) {
	env := newTestEnv(t)
	base := env.startS3()
	client := &http.Client{Timeout: 5 * time.Second}
	auth := func(req *http.Request) {
		req.Header.Set("X-API-Key", env.PAT)
	}

	// list buckets
	req, _ := http.NewRequest(http.MethodGet, base+"/", nil)
	auth(req)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("list buckets: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "nextfile") {
		t.Fatalf("buckets status=%d body=%s", resp.StatusCode, body)
	}

	// list objects
	req, _ = http.NewRequest(http.MethodGet, base+"/nextfile/", nil)
	auth(req)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("list objects: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "seed.txt") {
		t.Fatalf("list status=%d body=%s", resp.StatusCode, body)
	}

	// get
	req, _ = http.NewRequest(http.MethodGet, base+"/nextfile/seed.txt", nil)
	auth(req)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != "seed-content" {
		t.Fatalf("get status=%d data=%q", resp.StatusCode, data)
	}

	// put
	req, _ = http.NewRequest(http.MethodPut, base+"/nextfile/upload-s3.bin", bytes.NewReader([]byte("s3-upload")))
	auth(req)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("put status=%d", resp.StatusCode)
	}
	got, err := os.ReadFile(filepath.Join(env.Root, "upload-s3.bin"))
	if err != nil || string(got) != "s3-upload" {
		t.Fatalf("disk = %q err=%v", got, err)
	}

	// delete
	req, _ = http.NewRequest(http.MethodDelete, base+"/nextfile/upload-s3.bin", nil)
	auth(req)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != 200 {
		t.Fatalf("delete status=%d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(env.Root, "upload-s3.bin")); !os.IsNotExist(err) {
		t.Fatalf("file still exists after delete: %v", err)
	}

	// password auth via SigV4 + secret header
	req, _ = http.NewRequest(http.MethodGet, base+"/nextfile/seed.txt", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+env.User.Username+"/20200101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00")
	req.Header.Set("X-Nextfile-Secret", env.Password)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != "seed-content" {
		t.Fatalf("sigv4 auth get status=%d data=%q", resp.StatusCode, data)
	}
}

func TestNFSBasicOps(t *testing.T) {
	env := newTestEnv(t)
	host, port := env.startNFS()

	// Addr 留空，避免 NewTarget 走 portmapper；复用同一 RPC 连接做 MOUNT+NFS
	client, err := nfsclient.DialServiceAtPort(host, port)
	if err != nil {
		t.Fatalf("DialServiceAtPort: %v", err)
	}
	mount := &nfsclient.Mount{Client: client}
	auth := rpc.NewAuthUnix("tester", 1000, 1000)
	target, err := mount.Mount("/", auth.Auth())
	if err != nil {
		target, err = mount.Mount("", auth.Auth())
	}
	if err != nil {
		t.Fatalf("Mount: %v", err)
	}
	defer target.Close()
	defer mount.Close()

	entries, err := target.ReadDirPlus(".")
	if err != nil {
		t.Fatalf("ReadDirPlus: %v", err)
	}
	found := false
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.FileName)
		if e.FileName == "seed.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("seed.txt missing in %v", names)
	}

	f, err := target.Open("seed.txt")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "seed-content" {
		t.Fatalf("download = %q err=%v", data, err)
	}

	wf, err := target.OpenFile("upload-nfs.bin", 0o644)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if _, err := wf.Write([]byte("nfs-upload")); err != nil {
		_ = wf.Close()
		t.Fatalf("Write: %v", err)
	}
	if err := wf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(env.Root, "upload-nfs.bin"))
	if err != nil || string(got) != "nfs-upload" {
		t.Fatalf("disk = %q err=%v", got, err)
	}

	if _, err := target.Mkdir("nfs-dir", 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
}
