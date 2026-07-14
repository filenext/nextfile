package gateway

import (
	"net"
	"testing"

	"github.com/filenext/nextfile/internal/settings"
)

type stubAddr string

func (s stubAddr) Network() string { return "tcp" }
func (s stubAddr) String() string  { return string(s) }

type stubConn struct {
	net.Conn
	local net.Addr
}

func (c *stubConn) LocalAddr() net.Addr { return c.local }

func TestPublicIPForFTP_PublicHost(t *testing.T) {
	gw := settings.DefaultGateway()
	gw.PublicHost = "106.14.62.51"
	got := publicIPForFTP(gw, &stubConn{local: stubAddr("172.17.0.2:2121")})
	if got != "106,14,62,51" {
		t.Fatalf("got %q, want 106,14,62,51", got)
	}
}

func TestPublicIPForFTP_PreferPublicHostOverPrivateLocal(t *testing.T) {
	gw := settings.DefaultGateway()
	gw.PublicHost = "203.0.113.10"
	gw.FTP.Listen = "0.0.0.0"
	got := publicIPForFTP(gw, &stubConn{local: stubAddr("10.0.0.5:2121")})
	if got != "203,0,113,10" {
		t.Fatalf("got %q, want 203,0,113,10", got)
	}
}

func TestPublicIPForFTP_ListenSpecific(t *testing.T) {
	gw := settings.DefaultGateway()
	gw.FTP.Listen = "192.168.1.8"
	got := publicIPForFTP(gw, &stubConn{local: stubAddr("127.0.0.1:2121")})
	if got != "192,168,1,8" {
		t.Fatalf("got %q, want 192,168,1,8", got)
	}
}

func TestPublicIPForFTP_LocalAddrFallback(t *testing.T) {
	gw := settings.DefaultGateway()
	gw.FTP.Listen = "0.0.0.0"
	got := publicIPForFTP(gw, &stubConn{local: stubAddr("198.51.100.20:2121")})
	if got != "198,51,100,20" {
		t.Fatalf("got %q, want 198,51,100,20", got)
	}
}

func TestFTPPasvRange(t *testing.T) {
	gw := settings.DefaultGateway()
	min, max := ftpPasvRange(gw)
	if min != 2122 || max != 2131 {
		t.Fatalf("defaults: got %d-%d", min, max)
	}
	gw.FTP.PasvMinPort = 30000
	gw.FTP.PasvMaxPort = 30005
	min, max = ftpPasvRange(gw)
	if min != 30000 || max != 30005 {
		t.Fatalf("custom: got %d-%d", min, max)
	}
	ln, err := listenFTPPassive(gw)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if port < 30000 || port > 30005 {
		t.Fatalf("port %d outside range", port)
	}
}
