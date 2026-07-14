package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/settings"
)

// 极简 FTP（主动/被动均支持常见客户端基本操作），Basic 用户密码鉴权。
func (s *Server) startFTP(ctx context.Context, gw settings.Gateway) {
	addr := listenAddr(gw.FTP)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("gateway: FTP listen failed: %v", err)
		return
	}
	s.mu.Lock()
	s.ftpLn = ln
	s.mu.Unlock()
	min, max := ftpPasvRange(gw)
	log.Printf("gateway: FTP listening on %s (PASV %d-%d)", addr, min, max)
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
				log.Printf("gateway: FTP accept: %v", err)
				continue
			}
		}
		go s.handleFTP(ctx, conn, gw)
	}
}

func ftpPasvRange(gw settings.Gateway) (min, max int) {
	min, max = gw.FTP.PasvMinPort, gw.FTP.PasvMaxPort
	if min <= 0 || max <= 0 || max < min {
		return 2122, 2131
	}
	return min, max
}

func listenFTPPassive(gw settings.Gateway) (net.Listener, error) {
	min, max := ftpPasvRange(gw)
	var lastErr error
	for port := min; port <= max; port++ {
		ln, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", itoa(port)))
		if err == nil {
			return ln, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no free PASV port in %d-%d", min, max)
	}
	return nil, lastErr
}

func (s *Server) handleFTP(ctx context.Context, conn net.Conn, gw settings.Gateway) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))
	w := bufio.NewWriter(conn)
	r := bufio.NewReader(conn)
	write := func(code int, msg string) {
		fmt.Fprintf(w, "%d %s\r\n", code, msg)
		_ = w.Flush()
	}
	write(220, "NextFile FTP ready")

	var (
		user       string
		sess       *Session
		cwd        = "/"
		renameFrom string
		pasvLn     net.Listener
		activeAddr string // PORT/EPRT 主动模式
		typeI      = true
	)
	defer func() {
		if pasvLn != nil {
			_ = pasvLn.Close()
		}
	}()

	sid := s.FS.DefaultStorageID()
	dataConn := func() (net.Conn, error) {
		if activeAddr != "" {
			addr := activeAddr
			activeAddr = ""
			d := net.Dialer{Timeout: 30 * time.Second}
			return d.DialContext(ctx, "tcp", addr)
		}
		if pasvLn == nil {
			return nil, fmt.Errorf("use PASV/PORT first")
		}
		_ = pasvLn.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
		c, err := pasvLn.Accept()
		_ = pasvLn.Close()
		pasvLn = nil
		return c, err
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(cmd)
		arg = strings.TrimSpace(arg)

		switch cmd {
		case "USER":
			user = arg
			write(331, "password required")
		case "PASS":
			se, err := s.FS.AuthenticateCredential(user, arg)
			if err != nil {
				write(530, "login failed")
				return
			}
			sess = se
			write(230, "logged in")
		case "QUIT":
			write(221, "bye")
			return
		case "SYST":
			write(215, "UNIX Type: L8")
		case "FEAT":
			fmt.Fprintf(w, "211-Features:\r\n PASV\r\n EPSV\r\n PORT\r\n EPRT\r\n UTF8\r\n SIZE\r\n211 End\r\n")
			_ = w.Flush()
		case "TYPE":
			typeI = strings.HasPrefix(strings.ToUpper(arg), "I")
			_ = typeI
			write(200, "type ok")
		case "PWD", "XPWD":
			write(257, strconv.Quote(cwd))
		case "CWD", "XCWD":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			np := resolveFTPPath(cwd, arg)
			if _, err := s.FS.Stat(sess, sid, np); err != nil {
				write(550, "no such directory")
				continue
			}
			cwd = np
			write(250, "cwd ok")
		case "CDUP":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			cwd = path.Dir(cwd)
			if cwd == "." {
				cwd = "/"
			}
			write(250, "cdup ok")
		case "PORT":
			addr, err := parseFTPPort(arg)
			if err != nil {
				write(501, "bad PORT")
				continue
			}
			if pasvLn != nil {
				_ = pasvLn.Close()
				pasvLn = nil
			}
			activeAddr = addr
			write(200, "PORT ok")
		case "EPRT":
			addr, err := parseFTPEPRT(arg)
			if err != nil {
				write(501, "bad EPRT")
				continue
			}
			if pasvLn != nil {
				_ = pasvLn.Close()
				pasvLn = nil
			}
			activeAddr = addr
			write(200, "EPRT ok")
		case "PASV", "EPSV":
			if pasvLn != nil {
				_ = pasvLn.Close()
			}
			activeAddr = ""
			// 在固定端口范围内监听，便于防火墙 / Docker 放行（勿用 :0 临时端口）
			pln, err := listenFTPPassive(gw)
			if err != nil {
				write(425, "pasv failed")
				continue
			}
			pasvLn = pln
			addr := pln.Addr().(*net.TCPAddr)
			if cmd == "EPSV" {
				write(229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", addr.Port))
			} else {
				host := publicIPForFTP(gw, conn)
				p1, p2 := addr.Port/256, addr.Port%256
				write(227, fmt.Sprintf("Entering Passive Mode (%s,%d,%d)", host, p1, p2))
			}
		case "LIST", "NLST":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			target := cwd
			if arg != "" {
				target = resolveFTPPath(cwd, arg)
			}
			items, err := s.FS.List(sess, sid, target)
			if err != nil {
				write(550, ftpErrMsg(err, "list failed"))
				continue
			}
			write(150, "opening data connection")
			dc, err := dataConn()
			if err != nil {
				write(425, "data connection failed")
				continue
			}
			for _, it := range items {
				mode := "-rw-r--r--"
				if it.IsDir {
					mode = "drwxr-xr-x"
				}
				fmt.Fprintf(dc, "%s 1 owner group %12d %s %s\r\n",
					mode, it.Size, it.Modified.Format("Jan _2 15:04"), it.Name)
			}
			_ = dc.Close()
			write(226, "transfer complete")
		case "RETR":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			fp := resolveFTPPath(cwd, arg)
			rc, _, err := s.FS.Read(sess, sid, fp)
			if err != nil {
				write(550, ftpErrMsg(err, "not found"))
				continue
			}
			write(150, "opening data connection")
			dc, err := dataConn()
			if err != nil {
				_ = rc.Close()
				write(425, "data connection failed")
				continue
			}
			_, _ = io.Copy(dc, rc)
			_ = rc.Close()
			_ = dc.Close()
			write(226, "transfer complete")
		case "STOR":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			fp := resolveFTPPath(cwd, arg)
			write(150, "opening data connection")
			dc, err := dataConn()
			if err != nil {
				write(425, "data connection failed")
				continue
			}
			err = s.FS.Write(sess, sid, fp, dc, -1)
			_ = dc.Close()
			if err != nil {
				write(550, ftpErrMsg(err, "store failed"))
				continue
			}
			write(226, "transfer complete")
		case "MKD", "XMKD":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			fp := resolveFTPPath(cwd, arg)
			if err := s.FS.Mkdir(sess, sid, fp); err != nil {
				write(550, "mkdir failed")
				continue
			}
			write(257, strconv.Quote(fp))
		case "DELE", "RMD", "XRMD":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			fp := resolveFTPPath(cwd, arg)
			if err := s.FS.Delete(sess, sid, fp); err != nil {
				write(550, "delete failed")
				continue
			}
			write(250, "deleted")
		case "RNFR":
			renameFrom = resolveFTPPath(cwd, arg)
			write(350, "ready for RNTO")
		case "RNTO":
			if sess == nil || renameFrom == "" {
				write(503, "bad sequence")
				continue
			}
			to := resolveFTPPath(cwd, arg)
			if err := s.FS.Rename(sess, sid, renameFrom, to); err != nil {
				write(550, "rename failed")
				continue
			}
			renameFrom = ""
			write(250, "renamed")
		case "SIZE":
			if sess == nil {
				write(530, "not logged in")
				continue
			}
			fp := resolveFTPPath(cwd, arg)
			it, err := s.FS.Stat(sess, sid, fp)
			if err != nil || it.IsDir {
				write(550, "not found")
				continue
			}
			write(213, strconv.FormatInt(it.Size, 10))
		case "NOOP":
			write(200, "ok")
		case "OPTS":
			write(200, "ok")
		default:
			write(502, "command not implemented")
		}
	}
}

func ftpErrMsg(err error, fallback string) string {
	if errors.Is(err, ErrPermission) {
		return "permission denied"
	}
	if errors.Is(err, ErrNotFound) {
		return "not found"
	}
	return fallback
}

func resolveFTPPath(cwd, arg string) string {
	if arg == "" {
		return cwd
	}
	if strings.HasPrefix(arg, "/") {
		return path.Clean(arg)
	}
	return path.Clean(path.Join(cwd, arg))
}

// parseFTPPort: "h1,h2,h3,h4,p1,p2"
func parseFTPPort(arg string) (string, error) {
	parts := strings.Split(arg, ",")
	if len(parts) != 6 {
		return "", fmt.Errorf("bad port")
	}
	var nums [6]int
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 || n > 255 {
			return "", fmt.Errorf("bad port")
		}
		nums[i] = n
	}
	host := fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3])
	port := nums[4]*256 + nums[5]
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// parseFTPEPRT: "|1|host|port|" or "|2|host|port|"
func parseFTPEPRT(arg string) (string, error) {
	arg = strings.TrimSpace(arg)
	if len(arg) < 5 || arg[0] != '|' {
		return "", fmt.Errorf("bad eprt")
	}
	parts := strings.Split(arg, "|")
	// "", af, host, port, ""
	if len(parts) < 4 {
		return "", fmt.Errorf("bad eprt")
	}
	host := parts[2]
	port := parts[3]
	if host == "" || port == "" {
		return "", fmt.Errorf("bad eprt")
	}
	return net.JoinHostPort(host, port), nil
}

func publicIPForFTP(gw settings.Gateway, ctrl net.Conn) string {
	// PublicHost 为 PASV 伪装地址：Docker/NAT/域名场景必须填写客户端可达的 IP 或域名
	if h := strings.TrimSpace(gw.PublicHost); h != "" {
		if ip := resolveIPv4ForPASV(h); ip != nil {
			return ipv4ToPASV(ip)
		}
	}

	var candidates []string
	if h := strings.TrimSpace(gw.FTP.Listen); h != "" && h != "0.0.0.0" && h != "::" && h != "[::]" {
		candidates = append(candidates, h)
	}
	if ctrl != nil && ctrl.LocalAddr() != nil {
		la := ctrl.LocalAddr().String()
		if h, _, err := net.SplitHostPort(la); err == nil {
			candidates = append(candidates, h)
		} else {
			candidates = append(candidates, la)
		}
	}

	// 优先公网地址，避免容器内网 IP 被通告给外网客户端
	for _, c := range candidates {
		if ip := resolveIPv4ForPASV(c); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsPrivate() {
			return ipv4ToPASV(ip)
		}
	}
	for _, c := range candidates {
		if ip := resolveIPv4ForPASV(c); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			return ipv4ToPASV(ip)
		}
	}
	for _, c := range candidates {
		if ip := resolveIPv4ForPASV(c); ip != nil {
			return ipv4ToPASV(ip)
		}
	}
	return "127,0,0,1"
}

func resolveIPv4ForPASV(host string) net.IP {
	host = strings.TrimSpace(host)
	host = strings.Trim(host, "[]")
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4()
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		if ip := net.ParseIP(h); ip != nil {
			return ip.To4()
		}
		host = h
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return nil
}

func ipv4ToPASV(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil {
		return "127,0,0,1"
	}
	return fmt.Sprintf("%d,%d,%d,%d", v4[0], v4[1], v4[2], v4[3])
}
