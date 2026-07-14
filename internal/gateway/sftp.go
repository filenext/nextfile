package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"

	"github.com/filenext/nextfile/internal/settings"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func (s *Server) startSFTP(ctx context.Context, gw settings.Gateway) {
	addr := listenAddr(gw.SFTP)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("gateway: SFTP listen failed: %v", err)
		return
	}
	s.mu.Lock()
	s.sftpLn = ln
	s.mu.Unlock()

	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Printf("gateway: SFTP host key: %v", err)
		_ = ln.Close()
		return
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		log.Printf("gateway: SFTP signer: %v", err)
		_ = ln.Close()
		return
	}

	log.Printf("gateway: SFTP listening on %s", addr)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("gateway: SFTP accept: %v", err)
				continue
			}
		}
		go s.handleSFTPConn(ctx, conn, signer)
	}
}

func (s *Server) handleSFTPConn(ctx context.Context, conn net.Conn, signer ssh.Signer) {
	defer conn.Close()
	var sessOnce sync.Once
	var session *Session

	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			se, err := s.FS.AuthenticateCredential(c.User(), string(pass))
			if err != nil {
				return nil, fmt.Errorf("auth failed")
			}
			sessOnce.Do(func() { session = se })
			return nil, nil
		},
	}
	config.AddHostKey(signer)

	_, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)

	sid := s.FS.DefaultStorageID()
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "unknown")
			continue
		}
		ch, requests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go func(ch ssh.Channel, requests <-chan *ssh.Request) {
			defer ch.Close()
			for req := range requests {
				if req.Type == "subsystem" && string(req.Payload[4:]) == "sftp" {
					_ = req.Reply(true, nil)
					handlers := sftp.Handlers{
						FileGet:  &sftpHandler{fs: s.FS, sess: session, sid: sid},
						FilePut:  &sftpHandler{fs: s.FS, sess: session, sid: sid},
						FileCmd:  &sftpHandler{fs: s.FS, sess: session, sid: sid},
						FileList: &sftpHandler{fs: s.FS, sess: session, sid: sid},
					}
					server := sftp.NewRequestServer(ch, handlers)
					_ = server.Serve()
					_ = server.Close()
					return
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}(ch, requests)
	}
	_ = ctx
}

type sftpHandler struct {
	fs   *FS
	sess *Session
	sid  uint
}

func (h *sftpHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	if h.sess == nil {
		return nil, os.ErrPermission
	}
	rc, _, err := h.fs.Read(h.sess, h.sid, r.Filepath)
	if err != nil {
		return nil, mapOSErr(err)
	}
	return openSFTPReaderAt(rc)
}

func openSFTPReaderAt(rc io.ReadCloser) (io.ReaderAt, error) {
	if f, ok := rc.(*os.File); ok {
		return f, nil
	}
	type readerAtCloser interface {
		io.ReaderAt
		io.Closer
	}
	if rac, ok := rc.(readerAtCloser); ok {
		return rac, nil
	}
	// 非可随机读：落到临时文件，避免整包进内存
	tf, err := os.CreateTemp("", "nf-sftp-read-*")
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	_, copyErr := io.Copy(tf, rc)
	_ = rc.Close()
	if copyErr != nil {
		_ = tf.Close()
		_ = os.Remove(tf.Name())
		return nil, copyErr
	}
	if _, err := tf.Seek(0, io.SeekStart); err != nil {
		name := tf.Name()
		_ = tf.Close()
		_ = os.Remove(name)
		return nil, err
	}
	return &sftpTempReader{File: tf}, nil
}

// sftpTempReader 在 Close 时删除临时文件。
type sftpTempReader struct{ *os.File }

func (r *sftpTempReader) Close() error {
	name := r.File.Name()
	err := r.File.Close()
	_ = os.Remove(name)
	return err
}

func (h *sftpHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if h.sess == nil {
		return nil, os.ErrPermission
	}
	if !h.fs.CanWrite(h.sess, h.sid, r.Filepath) {
		return nil, os.ErrPermission
	}
	tf, err := os.CreateTemp("", "nf-sftp-write-*")
	if err != nil {
		return nil, err
	}
	return &sftpWriter{fs: h.fs, sess: h.sess, sid: h.sid, path: r.Filepath, tmp: tf}, nil
}

func (h *sftpHandler) Filecmd(r *sftp.Request) error {
	if h.sess == nil {
		return os.ErrPermission
	}
	switch r.Method {
	case "Rename":
		return mapOSErr(h.fs.Rename(h.sess, h.sid, r.Filepath, r.Target))
	case "Rmdir", "Remove":
		return mapOSErr(h.fs.Delete(h.sess, h.sid, r.Filepath))
	case "Mkdir":
		return mapOSErr(h.fs.Mkdir(h.sess, h.sid, r.Filepath))
	case "Setstat", "Symlink", "Link":
		return sftp.ErrSSHFxOpUnsupported
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

func (h *sftpHandler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if h.sess == nil {
		return nil, os.ErrPermission
	}
	if r.Method == "Stat" || r.Method == "Lstat" {
		item, err := h.fs.Stat(h.sess, h.sid, r.Filepath)
		if err != nil {
			return nil, mapOSErr(err)
		}
		return listerAt([]os.FileInfo{fileInfoFrom(item)}), nil
	}
	items, err := h.fs.List(h.sess, h.sid, r.Filepath)
	if err != nil {
		return nil, mapOSErr(err)
	}
	out := make([]os.FileInfo, 0, len(items))
	for _, it := range items {
		cc := it
		out = append(out, fileInfoFrom(&cc))
	}
	return listerAt(out), nil
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(f []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(f, l[offset:])
	if n < len(f) {
		return n, io.EOF
	}
	return n, nil
}

type sftpWriter struct {
	fs   *FS
	sess *Session
	sid  uint
	path string
	tmp  *os.File
	size int64
}

func (w *sftpWriter) WriteAt(p []byte, off int64) (int, error) {
	if _, err := w.tmp.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	n, err := w.tmp.Write(p)
	end := off + int64(n)
	if end > w.size {
		w.size = end
	}
	return n, err
}

func (w *sftpWriter) Close() error {
	name := w.tmp.Name()
	defer func() {
		_ = w.tmp.Close()
		_ = os.Remove(name)
	}()
	if _, err := w.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return mapOSErr(w.fs.Write(w.sess, w.sid, w.path, w.tmp, w.size))
}
