package gateway

import (
	"context"
	"log"
	"net"
	"strings"

	"github.com/filenext/nextfile/internal/settings"
	"github.com/go-git/go-billy/v5"
	"github.com/go-git/go-billy/v5/osfs"
	nfs "github.com/willscott/go-nfs"
	nfshelper "github.com/willscott/go-nfs/helpers"
)

// nfsExportHandler 在 NullAuth 之上通告 AUTH_UNIX，兼容 macOS / Linux 客户端。
type nfsExportHandler struct {
	nfs.Handler
}

func (h *nfsExportHandler) Mount(ctx context.Context, conn net.Conn, req nfs.MountRequest) (nfs.MountStatus, billy.Filesystem, []nfs.AuthFlavor) {
	status, fs, _ := h.Handler.Mount(ctx, conn, req)
	return status, fs, []nfs.AuthFlavor{nfs.AuthFlavorUnix, nfs.AuthFlavorNull}
}

func (s *Server) startNFS(ctx context.Context, gw settings.Gateway) {
	port := gw.NFS.Port
	if port <= 0 {
		port = 2049
	}
	listen := strings.TrimSpace(gw.NFS.Listen)
	if listen == "" {
		listen = "0.0.0.0"
	}
	addr := net.JoinHostPort(listen, itoa(port))

	root, err := s.FS.ResolveExportDir(gw.NFS.ExportPath)
	if err != nil {
		log.Printf("gateway: NFS export path invalid (%v); falling back to local storage root", err)
		root, err = s.FS.ResolveExportDir("")
		if err != nil {
			log.Printf("gateway: NFS resolve export dir: %v", err)
			return
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("gateway: NFS listen failed: %v", err)
		return
	}
	s.mu.Lock()
	s.nfsLn = ln
	s.mu.Unlock()

	bfs := osfs.New(root)
	base := nfshelper.NewCachingHandler(nfshelper.NewNullAuthHandler(bfs), 1024)
	handler := &nfsExportHandler{Handler: base}
	log.Printf("gateway: NFS listening on %s export=%s (client mounts host:/ — not the server disk path)",
		addr, root)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	if err := nfs.Serve(ln, handler); err != nil {
		select {
		case <-ctx.Done():
		default:
			log.Printf("gateway: NFS stopped: %v", err)
		}
	}
}
