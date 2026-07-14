package gateway

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/security"
)

func TestSMBAuthSystemUser(t *testing.T) {
	if _, err := exec.LookPath("smbclient"); err != nil {
		t.Skip("smbclient not installed")
	}
	env := newTestEnv(t)
	hash, ntlm, err := security.HashPasswordPair("s3cret!")
	if err != nil {
		t.Fatal(err)
	}
	u := models.User{Username: "smbuser", PasswordHash: hash, NTLMHash: ntlm, Role: models.RoleUser, Timezone: "UTC", WebLoginEnabled: 1}
	if err := env.DB.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "hi.txt"), []byte("ok"), 0o644)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &Server{FS: env.FS}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleSMB(c, root, "nextfile")
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	time.Sleep(20 * time.Millisecond)

	cmd := exec.Command("smbclient", "//127.0.0.1/nextfile", "-p", port, "-U", "smbuser%s3cret!",
		"--option=client min protocol=SMB2", "--option=client max protocol=SMB3",
		"-c", "ls")
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("smbclient auth: %v", err)
	}
	if !strings.Contains(string(out), "hi.txt") {
		t.Fatalf("missing hi.txt: %s", out)
	}

	cmd = exec.Command("smbclient", "//127.0.0.1/nextfile", "-p", port, "-U", "smbuser%wrong",
		"--option=client min protocol=SMB2", "--option=client max protocol=SMB3",
		"-c", "ls")
	out, err = cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected auth failure, got: %s", out)
	}
}
