package gateway

import (
	"testing"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/security"
	"github.com/studio-b12/gowebdav"
)

// 验证网关路径经 FS.can：无挂载的普通用户应被拒绝。
func TestWebDAVPermissionDenied(t *testing.T) {
	env := newTestEnv(t)
	hash, err := security.HashPassword("noperm")
	if err != nil {
		t.Fatal(err)
	}
	u := models.User{
		Username: "limited", PasswordHash: hash,
		Role: models.RoleUser, WebLoginEnabled: 1,
	}
	if err := env.DB.Create(&u).Error; err != nil {
		t.Fatal(err)
	}

	base := env.startWebDAV()
	c := gowebdav.NewClient(base, "limited", "noperm")
	_, err = c.ReadDir("/")
	if err == nil {
		t.Fatal("expected permission denial for user without mount")
	}

	// admin 仍可用
	ok := gowebdav.NewClient(base, env.User.Username, env.Password)
	if _, err := ok.ReadDir("/"); err != nil {
		t.Fatalf("admin ReadDir: %v", err)
	}

	// PAT 鉴权在 S3 侧；这里确认 AuthenticatePassword 对禁用用户失败
	u.Disabled = 1
	_ = env.DB.Save(&u)
	if _, err := env.FS.AuthenticatePassword("limited", "noperm"); err != ErrAuth {
		t.Fatalf("disabled user auth = %v want ErrAuth", err)
	}
}
