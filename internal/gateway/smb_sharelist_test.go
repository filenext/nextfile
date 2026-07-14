package gateway

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSMBClientListShares(t *testing.T) {
	if _, err := exec.LookPath("smbclient"); err != nil {
		t.Skip("smbclient not installed")
	}
	root := t.TempDir()
	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	cmd := exec.Command("smbclient", "-L", "//127.0.0.1", "-p", port, "-N",
		"--option=client min protocol=SMB2", "--option=client max protocol=SMB3", "-d", "2")
	out, err := cmd.CombinedOutput()
	t.Logf("smbclient -L:\n%s", out)
	if err != nil {
		t.Fatalf("smbclient -L: %v", err)
	}
	if !strings.Contains(string(out), "nextfile") {
		t.Fatalf("expected share nextfile in listing")
	}
}

// TestSMBClientSMB3Only 模拟 Mac/Win：客户端最低协议为 SMB3。
func TestSMBClientSMB3Only(t *testing.T) {
	if _, err := exec.LookPath("smbclient"); err != nil {
		t.Skip("smbclient not installed")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("smb3"), 0o644); err != nil {
		t.Fatal(err)
	}
	addr, stop := startTestSMB(t, root, "nextfile")
	defer stop()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	cmd := exec.Command("smbclient", "//127.0.0.1/nextfile", "-p", port, "-U", "admin%any",
		"--option=client min protocol=SMB3", "--option=client max protocol=SMB3",
		"-c", "ls")
	out, err := cmd.CombinedOutput()
	t.Logf("smbclient SMB3:\n%s", out)
	if err != nil {
		t.Fatalf("smbclient SMB3-only: %v", err)
	}
	if !strings.Contains(string(out), "a.txt") {
		t.Fatalf("expected a.txt in listing, got:\n%s", out)
	}
}
