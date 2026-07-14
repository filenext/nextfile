package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/glebarez/sqlite"
	"github.com/go-git/go-billy/v5/osfs"
	nfs "github.com/willscott/go-nfs"
	nfshelper "github.com/willscott/go-nfs/helpers"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/webdav"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type testEnv struct {
	t        *testing.T
	Root     string
	DB       *gorm.DB
	FS       *FS
	Server   *Server
	User     models.User
	Password string
	PAT      string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(
		&models.User{},
		&models.Storage{},
		&models.StorageMount{},
		&models.PathACLEntry{},
		&models.PersonalAccessToken{},
		&models.SysConfig{},
	); err != nil {
		t.Fatal(err)
	}

	dataRoot := filepath.Join(root, "data")
	if err := os.MkdirAll(dataRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dataRoot, "seed.txt"), []byte("seed-content"), 0o644)

	cfgJSON, _ := json.Marshal(map[string]string{"base_path": dataRoot})
	st := models.Storage{
		Name: "local", Driver: "local", RootPath: "/",
		Config: string(cfgJSON), Enabled: 1,
	}
	if err := db.Create(&st).Error; err != nil {
		t.Fatal(err)
	}

	hash, err := security.HashPassword("testpass")
	if err != nil {
		t.Fatal(err)
	}
	user := models.User{
		Username: "gwuser", PasswordHash: hash,
		Role: models.RoleAdmin, WebLoginEnabled: 1,
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}

	mgr := &storage.Manager{DB: db, Cfg: &config.Config{StorageLocalRoot: dataRoot}}
	perm := services.NewPermissionService(db)
	patSvc := services.NewPATService(db, perm)
	fs := NewFS(db, mgr, perm, patSvc)

	_, raw, err := patSvc.Create(user, services.CreateTokenInput{
		Name: "test", PermMask: services.PermAll,
		Scopes: []models.TokenScope{{StorageID: st.ID, Path: "/"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	gw := settings.DefaultGateway()
	gw.Enabled = true
	gw.DefaultStorageID = st.ID
	if err := settings.SaveSection(db, "gateway", gw, nil); err != nil {
		t.Fatal(err)
	}

	return &testEnv{
		t: t, Root: dataRoot, DB: db, FS: fs,
		Server: NewServer(fs), User: user, Password: "testpass", PAT: raw,
	}
}

func (e *testEnv) startWebDAV() string {
	e.t.Helper()
	sid := e.FS.DefaultStorageID()
	handler := &webdav.Handler{
		Prefix:     "/",
		FileSystem: &davFS{fs: e.FS, storageID: sid},
		LockSystem: webdav.NewMemLS(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		sess, err := e.Server.authHTTP(r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="NextFile WebDAV"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), sessKey{}, sess)
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	e.t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	go func() { _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String()
}

func (e *testEnv) startFTP() string {
	e.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	gw := settings.DefaultGateway()
	gw.PublicHost = "127.0.0.1"
	gw.FTP.Listen = "127.0.0.1"
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go e.Server.handleFTP(ctx, c, gw)
		}
	}()
	return ln.Addr().String()
}

func (e *testEnv) startSFTP() string {
	e.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		e.t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go e.Server.handleSFTPConn(ctx, c, signer)
		}
	}()
	return ln.Addr().String()
}

func (e *testEnv) startS3() string {
	e.t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", e.Server.serveS3)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	e.t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	go func() { _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String()
}

func (e *testEnv) startNFS() (host string, port int) {
	e.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	root, err := e.FS.ResolveExportDir("")
	if err != nil {
		e.t.Fatal(err)
	}
	bfs := osfs.New(root)
	handler := nfshelper.NewCachingHandler(nfshelper.NewNullAuthHandler(bfs), 1024)
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() { _ = nfs.Serve(ln, handler) }()
	time.Sleep(30 * time.Millisecond)
	tcp := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", tcp.Port
}
