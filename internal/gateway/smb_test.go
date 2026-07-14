package gateway

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hirochachacha/go-smb2"
)

// startTestSMB 在临时目录上启动内嵌 SMB2，返回地址与清理函数。
func startTestSMB(t *testing.T, root, share string) (addr string, cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go (&Server{}).handleSMB(c, root, share)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func dialSMB(t *testing.T, addr, share string) (*smb2.Share, func()) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     "guest",
			Password: "guest",
		},
	}
	s, err := d.Dial(conn)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("smb2 dial: %v", err)
	}
	_ = conn.SetDeadline(time.Time{}) // clear for subsequent ops
	fs, err := s.Mount(share)
	if err != nil {
		_ = s.Logoff()
		_ = conn.Close()
		t.Fatalf("mount %s: %v", share, err)
	}
	return fs, func() {
		_ = fs.Umount()
		_ = s.Logoff()
		_ = conn.Close()
	}
}

func TestSMBBasicUploadDownloadList(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("seed-data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()

	share, closeShare := dialSMB(t, addr, "nextfile")
	defer closeShare()

	// 列目录
	entries, err := share.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	if !names["hello.txt"] || !names["subdir"] {
		t.Fatalf("list missing expected entries: %v", names)
	}

	// 下载
	f, err := share.Open("hello.txt")
	if err != nil {
		t.Fatalf("Open download: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(data) != "seed-data" {
		t.Fatalf("download content = %q", data)
	}

	// 上传
	wf, err := share.Create("upload.bin")
	if err != nil {
		t.Fatalf("Create upload: %v", err)
	}
	payload := []byte("uploaded-via-smb2")
	if _, err := wf.Write(payload); err != nil {
		_ = wf.Close()
		t.Fatalf("Write: %v", err)
	}
	if err := wf.Close(); err != nil {
		t.Fatalf("Close write: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(root, "upload.bin"))
	if err != nil {
		t.Fatalf("read uploaded file on disk: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("uploaded content = %q want %q", got, payload)
	}

	// 再下载校验
	rf, err := share.Open("upload.bin")
	if err != nil {
		t.Fatalf("re-open upload: %v", err)
	}
	again, err := io.ReadAll(rf)
	_ = rf.Close()
	if err != nil || string(again) != string(payload) {
		t.Fatalf("re-download = %q err=%v", again, err)
	}

	// 子目录写入
	if err := share.Mkdir("subdir/nested", 0o755); err != nil {
		// Mkdir may not be exposed the same way; create file via OpenFile path
		t.Logf("Mkdir nested: %v (may be unsupported by client API)", err)
	}
	nf, err := share.Create("subdir/child.txt")
	if err != nil {
		t.Fatalf("Create in subdir: %v", err)
	}
	if _, err := nf.Write([]byte("child")); err != nil {
		_ = nf.Close()
		t.Fatal(err)
	}
	_ = nf.Close()
	if _, err := os.Stat(filepath.Join(root, "subdir", "child.txt")); err != nil {
		t.Fatalf("subdir file missing: %v", err)
	}
}

func TestSMBPathEscapeDenied(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o644)

	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()

	share, closeShare := dialSMB(t, addr, "nextfile")
	defer closeShare()

	// 试图读出根目录之外
	_, err := share.Open("../" + filepath.Base(outside) + "/secret.txt")
	if err == nil {
		// 即使 Open 成功也不应读到 outside；再检查内容是否落到 root 外
		t.Fatal("expected path escape open to fail")
	}

	// Create 越界也应失败
	_, err = share.Create("../../etc_passwd_probe")
	if err == nil {
		// 确认没有写到 root 之外
		if _, e := os.Stat(filepath.Join(root, "..", "..", "etc_passwd_probe")); e == nil {
			t.Fatal("path escape create wrote outside root")
		}
	}
}

func TestSMBRemoveAndRename(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "deleteme.txt"), []byte("bye"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "oldname.txt"), []byte("rename-me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "emptydir"), 0o755); err != nil {
		t.Fatal(err)
	}

	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()
	share, closeShare := dialSMB(t, addr, "nextfile")
	defer closeShare()

	if err := share.Remove("deleteme.txt"); err != nil {
		t.Fatalf("Remove file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "deleteme.txt")); !os.IsNotExist(err) {
		t.Fatalf("file still exists after Remove: %v", err)
	}

	if err := share.Rename("oldname.txt", "newname.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "oldname.txt")); !os.IsNotExist(err) {
		t.Fatal("old name still exists")
	}
	got, err := os.ReadFile(filepath.Join(root, "newname.txt"))
	if err != nil || string(got) != "rename-me" {
		t.Fatalf("renamed content err=%v data=%q", err, got)
	}

	if err := share.Remove("emptydir"); err != nil {
		t.Fatalf("Remove empty dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "emptydir")); !os.IsNotExist(err) {
		t.Fatalf("dir still exists: %v", err)
	}

	// 重名冲突（ReplaceIfExists=0）应失败
	_ = os.WriteFile(filepath.Join(root, "a.txt"), []byte("a"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "b.txt"), []byte("b"), 0o644)
	if err := share.Rename("a.txt", "b.txt"); err == nil {
		t.Fatal("expected rename collision to fail")
	}
}

func TestSMBWrongShareDenied(t *testing.T) {
	root := t.TempDir()
	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: "guest", Password: "x"}}
	s, err := d.Dial(conn)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer s.Logoff()
	if _, err := s.Mount("not-the-share"); err == nil {
		t.Fatal("expected wrong share mount to fail")
	}
}

func TestSMBIPCTreeConnect(t *testing.T) {
	root := t.TempDir()
	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: "guest", Password: "guest"}}
	s, err := d.Dial(conn)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer s.Logoff()
	// IPC$ 应可 TreeConnect（即使后续命名管道 RPC 未实现）
	if _, err := s.Mount("IPC$"); err != nil {
		t.Fatalf("mount IPC$: %v", err)
	}
}
