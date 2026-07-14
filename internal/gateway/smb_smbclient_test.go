package gateway

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestSMBClientCLI(t *testing.T) {
	if _, err := exec.LookPath("smbclient"); err != nil {
		t.Skip("smbclient not installed")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello-smbclient"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}

	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	gotPath := filepath.Join(root, "got.txt")
	putSrc := filepath.Join(root, "a.txt")
	cmd := exec.Command("smbclient", "//127.0.0.1/nextfile", "-p", port, "-U", "guest%", "-N",
		"--option=client min protocol=SMB2", "--option=client max protocol=SMB3",
		"-c", fmt.Sprintf("ls; get a.txt %s; put %s b.txt; ls sub; put %s sub/c.txt", gotPath, putSrc, putSrc))
	out, err := cmd.CombinedOutput()
	t.Logf("smbclient:\n%s", out)
	if err != nil {
		t.Fatalf("smbclient: %v", err)
	}

	got, err := os.ReadFile(gotPath)
	if err != nil || string(got) != "hello-smbclient" {
		t.Fatalf("download got=%q err=%v", got, err)
	}
	up, err := os.ReadFile(filepath.Join(root, "b.txt"))
	if err != nil || string(up) != "hello-smbclient" {
		t.Fatalf("upload b.txt=%q err=%v", up, err)
	}
	nested, err := os.ReadFile(filepath.Join(root, "sub", "c.txt"))
	if err != nil || string(nested) != "hello-smbclient" {
		t.Fatalf("upload sub/c.txt=%q err=%v", nested, err)
	}
}
