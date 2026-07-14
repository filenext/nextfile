package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/filenext/nextfile/internal/settings"
)

// 最小 SMB2 服务端：Negotiate / SessionSetup(guest) / TreeConnect /
// Create / Close / Read / Write / QueryDirectory / QueryInfo / SetInfo(删除/重命名)，含 compound。
// 兼容 go-smb2 与系统 smbclient 的列目录/上传/下载/删除/重命名；PathACL 细粒度仍以 WebDAV/REST 为准。

const (
	smb2Protocol = "\xfeSMB"
	smb2HdrSize  = 64

	smb2CmdNegotiate      = 0
	smb2CmdSessionSetup   = 1
	smb2CmdLogoff         = 2
	smb2CmdTreeConnect    = 3
	smb2CmdTreeDisconnect = 4
	smb2CmdCreate         = 5
	smb2CmdClose          = 6
	smb2CmdFlush          = 7
	smb2CmdRead           = 8
	smb2CmdWrite          = 9
	smb2CmdLock           = 10
	smb2CmdIoctl          = 11
	smb2CmdCancel         = 12
	smb2CmdEcho           = 13
	smb2CmdQueryDirectory = 14
	smb2CmdChangeNotify   = 15
	smb2CmdQueryInfo      = 16
	smb2CmdSetInfo        = 17

	statusOK                  = 0x00000000
	statusMoreProcessing      = 0xC0000016
	statusAccessDenied        = 0xC0000022
	statusObjectNameNF       = 0xC0000034
	statusObjectNameCollision = 0xC0000035
	statusNoSuchFile          = 0xC000000F
	statusNotSupported        = 0xC00000BB
	statusCancelled           = 0xC0000120
	statusNotifyEnumDir       = 0x0000010C
	statusInvalidParam        = 0xC000000D
	statusEndOfFile           = 0xC0000011
	statusDirectoryNotEmpty   = 0xC0000101
	statusNoMoreFiles         = 0x80000006
	statusBufferOverflow      = 0x80000005
	statusBadNetworkName      = 0xC00000CC
	statusFsDriverRequired    = 0xC0000228
	statusLogonFailure        = 0xC000006D

	fileSupersede    = 0
	fileOpenExisting = 1
	fileCreate       = 2
	fileOpenIf       = 3
	fileOverwrite    = 4
	fileOverwriteIf  = 5

	fileDirectoryFile = 0x00000001
	fileNonDirectory  = 0x00000040
	fileDeleteOnClose = 0x00001000

	smb2FlagsRelated = 0x00000004

	// MS-FSCC directory / file info classes
	fileDirectoryInformation       = 1
	fileBothDirectoryInformation   = 3
	fileBasicInformation           = 4
	fileStandardInformation        = 5
	fileInternalInformation        = 6
	fileEaInformation              = 7
	fileRenameInformation          = 10
	fileNamesInformation           = 12
	fileDispositionInformation     = 13
	fileEndOfFileInformation       = 20
	fileNetworkOpenInformation     = 34
	fileAttributeTagInformation    = 35
	fileIdBothDirectoryInformation = 37
	fileIdFullDirectoryInformation = 38

	smb2InfoFile       = 1
	smb2InfoFilesystem = 2
)

type smbFile struct {
	path          string
	isDir         bool
	isPipe        bool
	pipeName      string
	f             *os.File
	listing       []os.DirEntry
	listOff       int
	deleteOnClose bool
	rpcBound      bool
	pipeOut       []byte // 命名管道 Write 后待 Read 的 RPC 响应
}

type smbPendingNotify struct {
	cancel chan struct{}
}

type smbConnState struct {
	root       string
	share      string
	dialect    uint16
	sessionID  uint64
	treeID     uint32
	lastTreeID uint32 // 上一条请求的 TreeId（RELATED 继承用，勿用最后一次 TreeConnect）
	nextFID    uint64
	files      map[uint64]*smbFile
	mu         sync.Mutex
	lastFID    uint64
	rootFID    uint64 // 磁盘共享根目录句柄（供 FileId=FF..FF 的 QueryInfo）
	ipcTrees   map[uint32]bool
	fs         *FS
	sess       *Session
	challenge  [8]byte
	signingKey []byte
	conn       net.Conn
	writeMu    sync.Mutex
	notifies   map[uint64]*smbPendingNotify // MessageId → 挂起的 ChangeNotify
}

func (s *Server) startSMB(ctx context.Context, gw settings.Gateway) {
	port := gw.SMB.Port
	if port <= 0 {
		port = 445
	}
	listen := strings.TrimSpace(gw.SMB.Listen)
	if listen == "" {
		listen = "0.0.0.0"
	}
	addr := net.JoinHostPort(listen, itoa(port))
	root, err := s.FS.ResolveExportDir("")
	if err != nil {
		log.Printf("gateway: SMB resolve root: %v", err)
		return
	}
	share := strings.TrimSpace(gw.SMB.ShareName)
	if share == "" {
		share = "nextfile"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("gateway: SMB listen failed: %v", err)
		return
	}
	s.mu.Lock()
	s.smbLn = ln
	s.mu.Unlock()
	log.Printf("gateway: SMB listening on %s share=%s root=%s", addr, share, root)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("gateway: SMB accept: %v", err)
				continue
			}
		}
		go s.handleSMB(c, root, share)
	}
}

func (s *Server) handleSMB(conn net.Conn, root, share string) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	log.Printf("gateway: SMB conn from %s", remote)
	_ = conn.SetDeadline(time.Now().Add(30 * time.Minute))
	st := &smbConnState{
		root:     root,
		share:    share,
		files:    map[uint64]*smbFile{},
		ipcTrees: map[uint32]bool{},
		fs:       s.FS,
		conn:     conn,
		notifies: map[uint64]*smbPendingNotify{},
	}
	defer st.closeAll()

	for {
		pkt, err := readSMBPacket(conn)
		if err != nil {
			if err != io.EOF {
				log.Printf("gateway: SMB read from %s: %v", remote, err)
			}
			return
		}
		cmd := uint16(0xffff)
		if len(pkt) >= 14 && bytes.HasPrefix(pkt, []byte(smb2Protocol)) {
			cmd = binary.LittleEndian.Uint16(pkt[12:14])
		} else if bytes.HasPrefix(pkt, []byte{0xFF, 'S', 'M', 'B'}) {
			cmd = 0xff00
			log.Printf("gateway: SMB1 packet from %s cmd=0x%02x", remote, pkt[4])
		} else {
			log.Printf("gateway: SMB unknown protocol from %s len=%d head=%x", remote, len(pkt), pkt[:min(8, len(pkt))])
		}
		resp, err := st.handle(pkt)
		if err != nil {
			log.Printf("gateway: SMB handle error from %s cmd=%d: %v", remote, cmd, err)
			return
		}
		// ChangeNotify / Cancel：异步挂起或无响应
		if len(resp) == 0 {
			continue
		}
		if err := st.writeSigned(resp); err != nil {
			log.Printf("gateway: SMB write to %s: %v", remote, err)
			return
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func readSMBPacket(r io.Reader) ([]byte, error) {
	var nb [4]byte
	if _, err := io.ReadFull(r, nb[:]); err != nil {
		return nil, err
	}
	n := int(nb[1])<<16 | int(nb[2])<<8 | int(nb[3])
	if n <= 0 || n > 8<<20 {
		return nil, io.ErrUnexpectedEOF
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeSMBPacket(w io.Writer, body []byte) error {
	var nb [4]byte
	n := len(body)
	nb[1] = byte(n >> 16)
	nb[2] = byte(n >> 8)
	nb[3] = byte(n)
	if _, err := w.Write(nb[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func (st *smbConnState) writeSigned(resp []byte) error {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if st.conn == nil {
		return io.ErrClosedPipe
	}
	st.signPacket(resp)
	if len(resp) >= 12 && bytes.HasPrefix(resp, []byte(smb2Protocol)) {
		stt := binary.LittleEndian.Uint32(resp[8:12])
		rcmd := binary.LittleEndian.Uint16(resp[12:14])
		if stt != 0 || rcmd == smb2CmdSessionSetup || rcmd == smb2CmdTreeConnect || rcmd == smb2CmdNegotiate {
			log.Printf("gateway: SMB resp to %s cmd=%d status=0x%08x len=%d",
				st.conn.RemoteAddr().String(), rcmd, stt, len(resp))
		}
	}
	return writeSMBPacket(st.conn, resp)
}

func (st *smbConnState) closeAll() {
	st.writeMu.Lock()
	st.conn = nil
	st.writeMu.Unlock()

	st.mu.Lock()
	for mid, p := range st.notifies {
		select {
		case <-p.cancel:
		default:
			close(p.cancel)
		}
		delete(st.notifies, mid)
	}
	for _, f := range st.files {
		if f.f != nil {
			_ = f.f.Close()
		}
	}
	st.files = map[uint64]*smbFile{}
	st.mu.Unlock()
}

func (st *smbConnState) handle(pkt []byte) ([]byte, error) {
	if len(pkt) < 4 {
		return nil, io.ErrUnexpectedEOF
	}
	// SMB1 negotiate from old clients
	if bytes.HasPrefix(pkt, []byte{0xFF, 'S', 'M', 'B'}) {
		return st.smb1NegotiateResponse(pkt), nil
	}
	if len(pkt) < smb2HdrSize || !bytes.HasPrefix(pkt, []byte(smb2Protocol)) {
		return nil, io.ErrUnexpectedEOF
	}

	// 支持 compound（Create+QueryDirectory+Close 等）
	var parts [][]byte
	offset := 0
	for {
		if offset+smb2HdrSize > len(pkt) {
			return nil, io.ErrUnexpectedEOF
		}
		hdr := pkt[offset:]
		next := int(binary.LittleEndian.Uint32(hdr[20:24]))
		var msg []byte
		if next != 0 {
			if next < smb2HdrSize || next > len(hdr) {
				return nil, io.ErrUnexpectedEOF
			}
			msg = hdr[:next]
		} else {
			msg = hdr
		}
		resp := st.handleOne(msg)
		if resp != nil {
			parts = append(parts, resp)
		}
		// RELATED 必须继承「本连接上一条请求」的 Tree/Session，不能用最后一次 TreeConnect
		st.lastTreeID = binary.LittleEndian.Uint32(msg[36:40])
		if sid := binary.LittleEndian.Uint64(msg[40:48]); sid != 0 {
			st.sessionID = sid
		}
		if next == 0 {
			break
		}
		offset += next
	}
	if len(parts) == 0 {
		return nil, nil
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return stitchCompound(parts), nil
}

func stitchCompound(parts [][]byte) []byte {
	// 各响应 8 字节对齐，NextCommand 指向下一响应相对偏移
	var total int
	aligned := make([][]byte, len(parts))
	for i, p := range parts {
		n := len(p)
		pad := (8 - n%8) % 8
		if i == len(parts)-1 {
			pad = 0
		}
		buf := make([]byte, n+pad)
		copy(buf, p)
		aligned[i] = buf
		total += len(buf)
	}
	out := make([]byte, 0, total)
	for i, p := range aligned {
		if i < len(aligned)-1 {
			binary.LittleEndian.PutUint32(p[20:24], uint32(len(p)))
			binary.LittleEndian.PutUint32(p[16:20], binary.LittleEndian.Uint32(p[16:20])|0x00000001)
		} else {
			binary.LittleEndian.PutUint32(p[20:24], 0)
		}
		out = append(out, p...)
	}
	return out
}

func (st *smbConnState) handleOne(pkt []byte) []byte {
	cmd := binary.LittleEndian.Uint16(pkt[12:14])
	flags := binary.LittleEndian.Uint32(pkt[16:20])
	if flags&smb2FlagsRelated != 0 {
		// RELATED：继承上一条请求的 Session/Tree；FileId=全 F 时用上一 Create 的 FID
		// 注意：绝不能填「最后一次 TreeConnect」的 IPC$ tree，否则列目录后打开文件全是 NOT_FOUND
		if st.sessionID != 0 {
			binary.LittleEndian.PutUint64(pkt[40:48], st.sessionID)
		}
		if st.lastTreeID != 0 {
			binary.LittleEndian.PutUint32(pkt[36:40], st.lastTreeID)
		}
		st.patchRelatedFileID(pkt, cmd)
	}
	switch cmd {
	case smb2CmdNegotiate:
		return st.negotiate(pkt)
	case smb2CmdSessionSetup:
		return st.sessionSetup(pkt)
	case smb2CmdLogoff:
		return st.simpleOK(pkt, smb2CmdLogoff, 4)
	case smb2CmdTreeConnect:
		return st.treeConnect(pkt)
	case smb2CmdTreeDisconnect:
		return st.simpleOK(pkt, smb2CmdTreeDisconnect, 4)
	case smb2CmdCreate:
		return st.create(pkt)
	case smb2CmdClose:
		return st.closeFile(pkt)
	case smb2CmdFlush:
		return st.simpleOK(pkt, smb2CmdFlush, 4)
	case smb2CmdRead:
		return st.read(pkt)
	case smb2CmdWrite:
		return st.write(pkt)
	case smb2CmdLock:
		return st.lock(pkt)
	case smb2CmdIoctl:
		return st.ioctl(pkt)
	case smb2CmdCancel:
		st.cancelNotify(pkt)
		return nil // MS-SMB2：CANCEL 本身无响应
	case smb2CmdQueryDirectory:
		return st.queryDirectory(pkt)
	case smb2CmdQueryInfo:
		return st.queryInfo(pkt)
	case smb2CmdEcho:
		return st.simpleOK(pkt, smb2CmdEcho, 4)
	case smb2CmdChangeNotify:
		return st.changeNotify(pkt)
	case smb2CmdSetInfo:
		return st.setInfo(pkt)
	default:
		return st.statusOnly(pkt, cmd, statusNotSupported)
	}
}

func (st *smbConnState) patchRelatedFileID(pkt []byte, cmd uint16) {
	if st.lastFID == 0 {
		return
	}
	var off int
	switch cmd {
	case smb2CmdClose, smb2CmdFlush, smb2CmdIoctl, smb2CmdQueryDirectory, smb2CmdChangeNotify:
		off = smb2HdrSize + 8
	case smb2CmdRead, smb2CmdWrite:
		off = smb2HdrSize + 16
	case smb2CmdSetInfo:
		off = smb2HdrSize + 16 // FileId @ body+16
	case smb2CmdQueryInfo:
		off = smb2HdrSize + 24 // FileId @ body+24（不是 +16）
	default:
		return
	}
	if off+16 > len(pkt) {
		return
	}
	// 0xFF..FF 表示沿用 RELATED FileId
	allFF := true
	for i := 0; i < 16; i++ {
		if pkt[off+i] != 0xff {
			allFF = false
			break
		}
	}
	if !allFF {
		return
	}
	binary.LittleEndian.PutUint64(pkt[off:off+8], st.lastFID)
	binary.LittleEndian.PutUint64(pkt[off+8:off+16], st.lastFID)
}

func (st *smbConnState) smb1NegotiateResponse(req []byte) []byte {
	// 对 SMB1 Negotiate 回 DialectRevision=0x02FF（SMB 2.???），
	// 促使 Windows 再发正式 SMB2 Negotiate（含 3.1.1 contexts）。直接回 0x0202 会导致 Win 卡死/报错 67。
	_ = req
	hdr := make([]byte, smb2HdrSize)
	copy(hdr[0:4], smb2Protocol)
	binary.LittleEndian.PutUint16(hdr[4:6], smb2HdrSize)
	binary.LittleEndian.PutUint16(hdr[12:14], smb2CmdNegotiate)
	binary.LittleEndian.PutUint32(hdr[8:12], statusOK)
	binary.LittleEndian.PutUint16(hdr[14:16], 1) // CreditResponse
	binary.LittleEndian.PutUint32(hdr[16:20], 0x00000001) // SERVER_TO_REDIR

	body := make([]byte, 64)
	binary.LittleEndian.PutUint16(body[0:2], 65)
	binary.LittleEndian.PutUint16(body[2:4], 0)      // SecurityMode
	binary.LittleEndian.PutUint16(body[4:6], 0x02FF) // SMB 2.??? wildcard
	copy(body[8:24], []byte("NextFileSMB2GUID!!"))
	binary.LittleEndian.PutUint32(body[28:32], 1<<20)
	binary.LittleEndian.PutUint32(body[32:36], 1<<20)
	binary.LittleEndian.PutUint32(body[36:40], 1<<20)
	now := uint64(time.Now().UnixNano()/100 + 116444736000000000)
	binary.LittleEndian.PutUint64(body[40:48], now)
	binary.LittleEndian.PutUint64(body[48:56], now)
	return append(hdr, body...)
}

func copyHdr(dst, src []byte, cmd uint16, status uint32) {
	// SMB2 header: MessageId@24, ProcessId@32, TreeId@36, SessionId@40
	copy(dst, src[:smb2HdrSize])
	copy(dst[0:4], smb2Protocol)
	binary.LittleEndian.PutUint16(dst[4:6], smb2HdrSize)
	binary.LittleEndian.PutUint16(dst[6:8], binary.LittleEndian.Uint16(src[6:8])) // CreditCharge
	binary.LittleEndian.PutUint32(dst[8:12], status)
	binary.LittleEndian.PutUint16(dst[12:14], cmd)
	credits := binary.LittleEndian.Uint16(src[14:16])
	if credits < 64 {
		credits = 64
	}
	binary.LittleEndian.PutUint16(dst[14:16], credits)
	binary.LittleEndian.PutUint32(dst[16:20], 0x00000001) // SMB2_FLAGS_SERVER_TO_REDIR
	binary.LittleEndian.PutUint32(dst[20:24], 0)           // NextCommand
	// MessageId / ProcessId / TreeId 保持请求值（已 copy）
	for i := 48; i < 64; i++ {
		dst[i] = 0 // Signature
	}
}

func (st *smbConnState) statusOnly(req []byte, cmd uint16, status uint32) []byte {
	out := make([]byte, smb2HdrSize+8)
	copyHdr(out, req, cmd, status)
	binary.LittleEndian.PutUint16(out[smb2HdrSize:smb2HdrSize+2], 9)
	return out
}

func (st *smbConnState) simpleOK(req []byte, cmd uint16, structSize uint16) []byte {
	out := make([]byte, smb2HdrSize+8)
	copyHdr(out, req, cmd, statusOK)
	binary.LittleEndian.PutUint16(out[smb2HdrSize:smb2HdrSize+2], structSize)
	return out
}

func (st *smbConnState) negotiate(req []byte) []byte {
	// 只回客户端报过的方言。优先 3.1.1：Win10/11 在 3.0/3.0.2 会发
	// FSCTL_VALIDATE_NEGOTIATE_INFO，未实现时表现为「找不到网络名」(0x80070043)。
	dialect := uint16(0x0202)
	if len(req) >= smb2HdrSize+36 {
		body := req[smb2HdrSize:]
		nDial := int(binary.LittleEndian.Uint16(body[2:4]))
		off := 36
		offered := map[uint16]bool{}
		var list []string
		for i := 0; i < nDial && off+2 <= len(body); i++ {
			d := binary.LittleEndian.Uint16(body[off : off+2])
			off += 2
			offered[d] = true
			list = append(list, fmt.Sprintf("0x%04x", d))
		}
		for _, cand := range []uint16{0x0210, 0x0302, 0x0300, 0x0202, 0x0311} {
			if !offered[cand] {
				continue
			}
			st.dialect = cand
			log.Printf("gateway: SMB Negotiate offered=%v -> 0x%04x", list, cand)
			if cand == 0x0311 {
				return st.negotiate311(req)
			}
			return st.negotiateFixed(req, cand)
		}
		log.Printf("gateway: SMB Negotiate no common dialect offered=%v", list)
	}
	st.dialect = dialect
	return st.negotiateFixed(req, dialect)
}

func (st *smbConnState) negotiateFixed(req []byte, dialect uint16) []byte {
	secBlob := buildSPNEGONegTokenInitNTLM()
	out := make([]byte, smb2HdrSize+64+len(secBlob))
	copyHdr(out, req, smb2CmdNegotiate, statusOK)
	body := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(body[0:2], 65)
	binary.LittleEndian.PutUint16(body[2:4], 0x0001) // SIGNING_ENABLED（非 Guest 会话需要）
	binary.LittleEndian.PutUint16(body[4:6], dialect)
	binary.LittleEndian.PutUint16(body[6:8], 0)
	copy(body[8:24], []byte("NextFileSMB2GUID!!"))
	binary.LittleEndian.PutUint32(body[24:28], 0) // Capabilities（不声明加密）
	binary.LittleEndian.PutUint32(body[28:32], 1<<20)
	binary.LittleEndian.PutUint32(body[32:36], 1<<20)
	binary.LittleEndian.PutUint32(body[36:40], 1<<20)
	now := uint64(time.Now().UnixNano()/100 + 116444736000000000)
	binary.LittleEndian.PutUint64(body[40:48], now)
	binary.LittleEndian.PutUint64(body[48:56], now)
	secOff := uint16(smb2HdrSize + 64)
	binary.LittleEndian.PutUint16(body[56:58], secOff)
	binary.LittleEndian.PutUint16(body[58:60], uint16(len(secBlob)))
	binary.LittleEndian.PutUint32(body[60:64], 0)
	copy(out[secOff:], secBlob)
	return out
}

// negotiate311 SMB 3.1.1：必须带 Preauth Integrity Negotiate Context。
func (st *smbConnState) negotiate311(req []byte) []byte {
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	// Context data: HashAlgorithmCount + SaltLength + SHA-512 + Salt
	ctxData := make([]byte, 6+len(salt))
	binary.LittleEndian.PutUint16(ctxData[0:2], 1)              // HashAlgorithmCount
	binary.LittleEndian.PutUint16(ctxData[2:4], uint16(len(salt)))
	binary.LittleEndian.PutUint16(ctxData[4:6], 0x0001) // SHA-512
	copy(ctxData[6:], salt)
	ctx := make([]byte, 8+len(ctxData))
	binary.LittleEndian.PutUint16(ctx[0:2], 0x0001) // SMB2_PREAUTH_INTEGRITY_CAPABILITIES
	binary.LittleEndian.PutUint16(ctx[2:4], uint16(len(ctxData)))
	copy(ctx[8:], ctxData)

	secBlob := buildSPNEGONegTokenInitNTLM()
	secOff := uint32(smb2HdrSize + 64)
	ctxOff := (secOff + uint32(len(secBlob)) + 7) &^ 7 // 8 字节对齐
	out := make([]byte, int(ctxOff)+len(ctx))
	copyHdr(out, req, smb2CmdNegotiate, statusOK)
	body := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(body[0:2], 65)
	binary.LittleEndian.PutUint16(body[2:4], 0x0001) // SIGNING_ENABLED
	binary.LittleEndian.PutUint16(body[4:6], 0x0311)
	binary.LittleEndian.PutUint16(body[6:8], 1) // NegotiateContextCount
	copy(body[8:24], []byte("NextFileSMB2GUID!!"))
	binary.LittleEndian.PutUint32(body[24:28], 0)
	binary.LittleEndian.PutUint32(body[28:32], 1<<20)
	binary.LittleEndian.PutUint32(body[32:36], 1<<20)
	binary.LittleEndian.PutUint32(body[36:40], 1<<20)
	now := uint64(time.Now().UnixNano()/100 + 116444736000000000)
	binary.LittleEndian.PutUint64(body[40:48], now)
	binary.LittleEndian.PutUint64(body[48:56], now)
	binary.LittleEndian.PutUint16(body[56:58], uint16(secOff))
	binary.LittleEndian.PutUint16(body[58:60], uint16(len(secBlob)))
	binary.LittleEndian.PutUint32(body[60:64], ctxOff)
	copy(out[secOff:], secBlob)
	copy(out[ctxOff:], ctx)
	return out
}

func buildSPNEGOAcceptCompleted() []byte {
	// NegTokenResp { negState [0] accept-completed(0) }
	return []byte{0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00}
}

func (st *smbConnState) treeConnect(req []byte) []byte {
	if len(req) < smb2HdrSize+8 {
		return st.statusOnly(req, smb2CmdTreeConnect, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	pathOff := binary.LittleEndian.Uint16(body[4:6])
	pathLen := binary.LittleEndian.Uint16(body[6:8])
	if int(pathOff)+int(pathLen) > len(req) {
		return st.statusOnly(req, smb2CmdTreeConnect, statusInvalidParam)
	}
	pathUTF16 := req[pathOff : pathOff+pathLen]
	// Windows 路径长度常含末尾 UTF-16 NUL，不剔除会导致 want="nextfile\0" → 错误 67
	path := strings.Trim(utf16BytesToString(pathUTF16), "\x00")
	normalized := strings.ReplaceAll(path, `/`, `\`)
	unc := strings.HasPrefix(normalized, `\\`)
	var parts []string
	for _, p := range strings.Split(normalized, `\`) {
		p = strings.Trim(p, "\x00 ")
		if p != "" {
			parts = append(parts, p)
		}
	}
	var want string
	if n := len(parts); n > 0 {
		want = parts[n-1]
	}

	shareType := byte(0x01) // DISK
	switch {
	case strings.EqualFold(want, "IPC$"):
		shareType = 0x02 // PIPE
	case want == "" || strings.EqualFold(want, st.share):
		shareType = 0x01
	case len(parts) == 1 && unc:
		shareType = 0x01
	case len(parts) >= 2 && strings.EqualFold(parts[len(parts)-1], st.share):
		// \\host\nextfile\... Windows 偶发带尾段
		shareType = 0x01
	default:
		log.Printf("gateway: SMB TreeConnect rejected path=%q want=%q share=%q", path, want, st.share)
		return st.statusOnly(req, smb2CmdTreeConnect, statusBadNetworkName)
	}

	st.treeID = 1
	if shareType == 0x02 {
		st.treeID = 2
		st.ipcTrees[st.treeID] = true
	} else {
		delete(st.ipcTrees, st.treeID)
		st.ensureRootHandle()
	}
	st.lastTreeID = st.treeID // 紧随 TreeConnect 的 RELATED 落到正确树
	log.Printf("gateway: SMB TreeConnect ok path=%q type=%d tree=%d", path, shareType, st.treeID)
	out := make([]byte, smb2HdrSize+16)
	copyHdr(out, req, smb2CmdTreeConnect, statusOK)
	binary.LittleEndian.PutUint32(out[36:40], st.treeID)
	binary.LittleEndian.PutUint64(out[40:48], st.sessionID)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 16)
	b[2] = shareType
	b[3] = 0
	binary.LittleEndian.PutUint32(b[4:8], 0)
	binary.LittleEndian.PutUint32(b[8:12], 0)
	binary.LittleEndian.PutUint32(b[12:16], 0x001F01FF) // MaximalAccess
	return out
}

func (st *smbConnState) create(req []byte) []byte {
	if len(req) < smb2HdrSize+56 {
		return st.statusOnly(req, smb2CmdCreate, statusInvalidParam)
	}
	treeID := binary.LittleEndian.Uint32(req[36:40])
	body := req[smb2HdrSize:]
	nameOff := binary.LittleEndian.Uint16(body[44:46])
	nameLen := binary.LittleEndian.Uint16(body[46:48])
	// MS-SMB2 CREATE: ShareAccess@32, CreateDisposition@36, CreateOptions@40
	disp := binary.LittleEndian.Uint32(body[36:40])
	options := binary.LittleEndian.Uint32(body[40:44])
	var name string
	if nameLen > 0 && int(nameOff)+int(nameLen) <= len(req) {
		name = utf16BytesToString(req[nameOff : nameOff+nameLen])
	}
	name = strings.Trim(name, "\x00")
	if st.ipcTrees[treeID] {
		log.Printf("gateway: SMB Create on IPC$ tree=%d name=%q", treeID, name)
		return st.createPipe(req, name)
	}
	name = normalizeSMBPath(name, st.share)
	full := filepath.Join(st.root, filepath.FromSlash(name))
	if !underRoot(st.root, full) {
		return st.statusOnly(req, smb2CmdCreate, statusAccessDenied)
	}

	wantDir := options&fileDirectoryFile != 0
	var (
		fi     os.FileInfo
		err    error
		f      *os.File
		action uint32 = 1 // FILE_OPENED
	)
	switch disp {
	case fileCreate:
		action = 2 // FILE_CREATED
		if wantDir {
			err = os.Mkdir(full, 0o755)
			if err == nil {
				fi, err = os.Stat(full)
			}
		} else {
			f, err = os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o644)
			if err == nil {
				fi, err = f.Stat()
			}
		}
	case fileSupersede, fileOpenIf, fileOverwriteIf:
		if disp == fileSupersede {
			disp = fileOverwriteIf
		}
		_, statErr := os.Stat(full)
		existed := statErr == nil
		if wantDir {
			_ = os.MkdirAll(full, 0o755)
			fi, err = os.Stat(full)
		} else {
			flags := os.O_RDWR | os.O_CREATE
			if disp == fileOverwriteIf {
				flags |= os.O_TRUNC
			}
			f, err = os.OpenFile(full, flags, 0o644)
			if err == nil {
				fi, err = f.Stat()
			}
		}
		if err == nil {
			if !existed {
				action = 2
			} else if disp == fileOverwriteIf {
				action = 3 // FILE_OVERWRITTEN
			}
		}
	case fileOverwrite:
		action = 3
		f, err = os.OpenFile(full, os.O_RDWR|os.O_TRUNC, 0o644)
		if err == nil {
			fi, err = f.Stat()
		}
	default: // open
		fi, err = os.Stat(full)
		if err != nil {
			return st.statusOnly(req, smb2CmdCreate, statusObjectNameNF)
		}
		if wantDir && !fi.IsDir() {
			return st.statusOnly(req, smb2CmdCreate, statusObjectNameNF)
		}
		if !fi.IsDir() {
			f, err = os.OpenFile(full, os.O_RDWR, 0)
			if err != nil {
				f, err = os.Open(full) // fallback read-only
			}
		}
	}
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("gateway: SMB Create not found name=%q", name)
			return st.statusOnly(req, smb2CmdCreate, statusObjectNameNF)
		}
		log.Printf("gateway: SMB Create denied name=%q: %v", name, err)
		return st.statusOnly(req, smb2CmdCreate, statusAccessDenied)
	}

	st.mu.Lock()
	st.nextFID++
	fid := st.nextFID
	sf := &smbFile{
		path:          full,
		isDir:         fi.IsDir(),
		f:             f,
		deleteOnClose: options&fileDeleteOnClose != 0,
	}
	if sf.isDir {
		sf.listing = buildDirListing(full)
	}
	st.files[fid] = sf
	st.lastFID = fid
	st.mu.Unlock()
	if name != "" {
		log.Printf("gateway: SMB Create ok name=%q dir=%v fid=%d entries=%d", name, sf.isDir, fid, len(sf.listing))
	}

	out := make([]byte, smb2HdrSize+88)
	copyHdr(out, req, smb2CmdCreate, statusOK)
	binary.LittleEndian.PutUint32(out[36:40], st.treeID)
	binary.LittleEndian.PutUint64(out[40:48], st.sessionID)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 89)
	binary.LittleEndian.PutUint32(b[4:8], action)
	fillFileTimes(b[8:40], fi)
	binary.LittleEndian.PutUint64(b[40:48], uint64(fi.Size())) // alloc
	binary.LittleEndian.PutUint64(b[48:56], uint64(fi.Size()))
	binary.LittleEndian.PutUint32(b[56:60], fileAttrs(fi))
	binary.LittleEndian.PutUint64(b[64:72], fid) // FileId persistent
	binary.LittleEndian.PutUint64(b[72:80], fid) // FileId volatile
	return out
}

func (st *smbConnState) closeFile(req []byte) []byte {
	if len(req) < smb2HdrSize+24 {
		return st.statusOnly(req, smb2CmdClose, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	fid := binary.LittleEndian.Uint64(body[8:16])
	st.mu.Lock()
	f, ok := st.files[fid]
	if ok {
		delete(st.files, fid)
	}
	st.mu.Unlock()
	if ok && f != nil {
		if f.f != nil {
			_ = f.f.Close()
			f.f = nil
		}
		if f.deleteOnClose {
			if err := os.Remove(f.path); err != nil {
				if f.isDir && !os.IsNotExist(err) {
					return st.statusOnly(req, smb2CmdClose, statusDirectoryNotEmpty)
				}
				if !os.IsNotExist(err) {
					return st.statusOnly(req, smb2CmdClose, statusAccessDenied)
				}
			}
		}
	}
	out := make([]byte, smb2HdrSize+60)
	copyHdr(out, req, smb2CmdClose, statusOK)
	binary.LittleEndian.PutUint16(out[smb2HdrSize:smb2HdrSize+2], 60)
	return out
}

func (st *smbConnState) lock(req []byte) []byte {
	// macOS Finder 会大量发字节范围锁；精简实现直接成功（空操作）。
	if len(req) < smb2HdrSize+48 {
		return st.statusOnly(req, smb2CmdLock, statusInvalidParam)
	}
	return st.simpleOK(req, smb2CmdLock, 4)
}

func (st *smbConnState) read(req []byte) []byte {
	if len(req) < smb2HdrSize+48 {
		return st.statusOnly(req, smb2CmdRead, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	length := binary.LittleEndian.Uint32(body[4:8])
	offset := binary.LittleEndian.Uint64(body[8:16])
	fid := binary.LittleEndian.Uint64(body[16:24])
	st.mu.Lock()
	f := st.files[fid]
	st.mu.Unlock()
	if f == nil {
		return st.statusOnly(req, smb2CmdRead, statusInvalidParam)
	}
	if f.isPipe {
		return st.readPipe(req, f, length)
	}
	if f.f == nil {
		return st.statusOnly(req, smb2CmdRead, statusInvalidParam)
	}
	if length > 1<<20 {
		length = 1 << 20
	}
	buf := make([]byte, length)
	n, err := f.f.ReadAt(buf, int64(offset))
	if n == 0 && (err == io.EOF || err != nil) {
		return st.statusOnly(req, smb2CmdRead, statusEndOfFile)
	}
	buf = buf[:n]
	out := make([]byte, smb2HdrSize+16+len(buf))
	copyHdr(out, req, smb2CmdRead, statusOK)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 17)
	b[2] = uint8(smb2HdrSize + 16) // DataOffset
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(buf)))
	copy(out[smb2HdrSize+16:], buf)
	return out
}

func (st *smbConnState) readPipe(req []byte, f *smbFile, length uint32) []byte {
	st.mu.Lock()
	data := f.pipeOut
	f.pipeOut = nil
	st.mu.Unlock()
	if len(data) == 0 {
		return st.statusOnly(req, smb2CmdRead, statusEndOfFile)
	}
	if length > 0 && int(length) < len(data) {
		data = data[:length]
	}
	out := make([]byte, smb2HdrSize+16+len(data))
	copyHdr(out, req, smb2CmdRead, statusOK)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 17)
	b[2] = uint8(smb2HdrSize + 16)
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(data)))
	copy(out[smb2HdrSize+16:], data)
	return out
}

func (st *smbConnState) write(req []byte) []byte {
	if len(req) < smb2HdrSize+48 {
		return st.statusOnly(req, smb2CmdWrite, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	dataOff := binary.LittleEndian.Uint16(body[2:4])
	length := binary.LittleEndian.Uint32(body[4:8])
	offset := binary.LittleEndian.Uint64(body[8:16])
	fid := binary.LittleEndian.Uint64(body[16:24])
	st.mu.Lock()
	f := st.files[fid]
	st.mu.Unlock()
	if f == nil {
		return st.statusOnly(req, smb2CmdWrite, statusInvalidParam)
	}
	if int(dataOff)+int(length) > len(req) {
		return st.statusOnly(req, smb2CmdWrite, statusInvalidParam)
	}
	data := req[int(dataOff) : int(dataOff)+int(length)]
	if f.isPipe {
		rpcOut := st.handlePipeRPC(f, data)
		if rpcOut == nil {
			log.Printf("gateway: SMB pipe write failed pipe=%s len=%d", f.pipeName, length)
			return st.statusOnly(req, smb2CmdWrite, statusInvalidParam)
		}
		st.mu.Lock()
		f.pipeOut = rpcOut
		st.mu.Unlock()
		out := make([]byte, smb2HdrSize+16)
		copyHdr(out, req, smb2CmdWrite, statusOK)
		b := out[smb2HdrSize:]
		binary.LittleEndian.PutUint16(b[0:2], 17)
		binary.LittleEndian.PutUint32(b[4:8], length)
		return out
	}
	if f.f == nil {
		return st.statusOnly(req, smb2CmdWrite, statusInvalidParam)
	}
	n, err := f.f.WriteAt(data, int64(offset))
	if err != nil {
		return st.statusOnly(req, smb2CmdWrite, statusAccessDenied)
	}
	out := make([]byte, smb2HdrSize+16)
	copyHdr(out, req, smb2CmdWrite, statusOK)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 17)
	binary.LittleEndian.PutUint32(b[4:8], uint32(n))
	return out
}

func (st *smbConnState) queryDirectory(req []byte) []byte {
	if len(req) < smb2HdrSize+32 {
		return st.statusOnly(req, smb2CmdQueryDirectory, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	infoClass := body[2]
	fid := binary.LittleEndian.Uint64(body[8:16])
	flags := body[3]
	nameOff := binary.LittleEndian.Uint16(body[24:26])
	nameLen := binary.LittleEndian.Uint16(body[26:28])
	outBufLen := binary.LittleEndian.Uint32(body[28:32])
	pattern := "*"
	if nameLen > 0 && int(nameOff)+int(nameLen) <= len(req) {
		pattern = utf16BytesToString(req[nameOff : nameOff+nameLen])
		pattern = strings.Trim(pattern, "\x00")
		if pattern == "" {
			pattern = "*"
		}
	}
	st.mu.Lock()
	f := st.files[fid]
	st.mu.Unlock()
	if f == nil || !f.isDir {
		return st.statusOnly(req, smb2CmdQueryDirectory, statusInvalidParam)
	}
	const smb2RestartScans = 0x01
	const smb2ReturnSingleEntry = 0x02
	if flags&smb2RestartScans != 0 {
		if f.path != "" {
			f.listing = buildDirListing(f.path)
		}
		f.listOff = 0
	}
	if f.listOff >= len(f.listing) {
		return st.statusOnly(req, smb2CmdQueryDirectory, statusNoMoreFiles)
	}
	if outBufLen < 64 {
		outBufLen = 64
	}
	// smbclient 常用 FileIdBothDirectoryInformation(37) / FileBoth(3)
	switch infoClass {
	case fileDirectoryInformation, fileBothDirectoryInformation,
		fileNamesInformation, fileIdBothDirectoryInformation, fileIdFullDirectoryInformation:
	default:
		infoClass = fileIdBothDirectoryInformation
	}

	single := flags&smb2ReturnSingleEntry != 0
	var payload bytes.Buffer
	var lastEntryStart = -1
	start := f.listOff
	nReturned := 0
	for i := start; i < len(f.listing); i++ {
		ent := f.listing[i]
		f.listOff = i + 1
		if !smbDirNameMatch(pattern, ent.Name()) {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		entry := encodeDirEntry(infoClass, ent.Name(), info, uint64(i+1))
		if payload.Len()+len(entry) > int(outBufLen) && payload.Len() > 0 {
			// 本条放不下：回退游标，下次再发
			f.listOff = i
			break
		}
		lastEntryStart = payload.Len()
		payload.Write(entry)
		nReturned++
		if single {
			break
		}
	}
	if payload.Len() == 0 {
		// 首次扫描无匹配 → NO_SUCH_FILE；后续游标耗尽 → NO_MORE_FILES
		if start == 0 {
			return st.statusOnly(req, smb2CmdQueryDirectory, statusObjectNameNF)
		}
		return st.statusOnly(req, smb2CmdQueryDirectory, statusNoMoreFiles)
	}
	// 常规 * 全量枚举太吵；只记单条/有过滤模式的请求（便于对照 Mac/Win 行为）
	if single || (pattern != "*" && pattern != "*.*") {
		log.Printf("gateway: SMB QueryDirectory fid=%d returned=%d listOff=%d/%d class=%d flags=0x%02x pat=%q single=%v outBuf=%d",
			fid, nReturned, f.listOff, len(f.listing), infoClass, flags, pattern, single, outBufLen)
	}
	data := payload.Bytes()
	if lastEntryStart >= 0 {
		binary.LittleEndian.PutUint32(data[lastEntryStart:lastEntryStart+4], 0)
	}
	out := make([]byte, smb2HdrSize+8+len(data))
	copyHdr(out, req, smb2CmdQueryDirectory, statusOK)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[2:4], uint16(smb2HdrSize+8))
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(data)))
	copy(out[smb2HdrSize+8:], data)
	return out
}

// smbDirNameMatch 匹配 QueryDirectory 的 FileName 模式（* / ? / 精确名）。
func smbDirNameMatch(pattern, name string) bool {
	if pattern == "*" || pattern == "*.*" {
		return true
	}
	pl := strings.ToLower(pattern)
	nl := strings.ToLower(name)
	if !strings.ContainsAny(pl, "*?") {
		return pl == nl
	}
	ok, err := filepath.Match(pl, nl)
	return err == nil && ok
}

// changeNotify 挂起请求：约 45s 无变更则回 STATUS_NOTIFY_ENUM_DIR，避免 NOT_SUPPORTED 触发 Finder 狂刷列目录。
func (st *smbConnState) changeNotify(req []byte) []byte {
	if len(req) < smb2HdrSize+32 {
		return st.statusOnly(req, smb2CmdChangeNotify, statusInvalidParam)
	}
	mid := binary.LittleEndian.Uint64(req[24:32])
	reqCopy := append([]byte(nil), req...)
	cancel := make(chan struct{})
	st.mu.Lock()
	if st.notifies == nil {
		st.notifies = map[uint64]*smbPendingNotify{}
	}
	// 同 MessageId 重复：取消旧的
	if old := st.notifies[mid]; old != nil {
		close(old.cancel)
	}
	st.notifies[mid] = &smbPendingNotify{cancel: cancel}
	st.mu.Unlock()

	go func() {
		timer := time.NewTimer(45 * time.Second)
		defer timer.Stop()
		status := uint32(statusNotifyEnumDir)
		select {
		case <-cancel:
			status = statusCancelled
		case <-timer.C:
		}
		st.mu.Lock()
		delete(st.notifies, mid)
		st.mu.Unlock()
		out := make([]byte, smb2HdrSize+8)
		copyHdr(out, reqCopy, smb2CmdChangeNotify, status)
		binary.LittleEndian.PutUint16(out[smb2HdrSize:smb2HdrSize+2], 9)
		_ = st.writeSigned(out)
	}()
	return nil
}

func (st *smbConnState) cancelNotify(req []byte) {
	if len(req) < 32 {
		return
	}
	mid := binary.LittleEndian.Uint64(req[24:32])
	st.mu.Lock()
	p := st.notifies[mid]
	if p != nil {
		delete(st.notifies, mid)
	}
	st.mu.Unlock()
	if p != nil {
		select {
		case <-p.cancel:
		default:
			close(p.cancel)
		}
	}
}

func encodeDirEntry(infoClass uint8, name string, info os.FileInfo, fileIndex uint64) []byte {
	nameUTF16 := stringToUTF16Bytes(name)
	fixed := 64
	switch infoClass {
	case fileNamesInformation:
		fixed = 12
	case fileBothDirectoryInformation:
		fixed = 94
	case fileIdFullDirectoryInformation:
		fixed = 80
	case fileIdBothDirectoryInformation:
		fixed = 104
	}
	entryLen := fixed + len(nameUTF16)
	for entryLen%8 != 0 {
		entryLen++
	}
	entry := make([]byte, entryLen)
	binary.LittleEndian.PutUint32(entry[0:4], uint32(entryLen))
	binary.LittleEndian.PutUint32(entry[4:8], uint32(fileIndex))
	switch infoClass {
	case fileNamesInformation:
		binary.LittleEndian.PutUint32(entry[8:12], uint32(len(nameUTF16)))
		copy(entry[12:], nameUTF16)
	default:
		fillFileTimes(entry[8:40], info)
		size := uint64(0)
		if !info.IsDir() {
			size = uint64(info.Size())
		}
		binary.LittleEndian.PutUint64(entry[40:48], size) // EndOfFile
		binary.LittleEndian.PutUint64(entry[48:56], size) // AllocationSize
		binary.LittleEndian.PutUint32(entry[56:60], fileAttrs(info))
		binary.LittleEndian.PutUint32(entry[60:64], uint32(len(nameUTF16)))
		switch infoClass {
		case fileDirectoryInformation:
			copy(entry[64:], nameUTF16)
		case fileBothDirectoryInformation:
			copy(entry[94:], nameUTF16)
		case fileIdFullDirectoryInformation:
			binary.LittleEndian.PutUint64(entry[72:80], fileIndex)
			copy(entry[80:], nameUTF16)
		case fileIdBothDirectoryInformation:
			binary.LittleEndian.PutUint64(entry[96:104], fileIndex)
			copy(entry[104:], nameUTF16)
		default:
			copy(entry[64:], nameUTF16)
		}
	}
	return entry
}

// buildDirListing 含 "."/".."，macOS Finder 依赖这两项解析目录枚举。
func buildDirListing(dirPath string) []os.DirEntry {
	ents, _ := os.ReadDir(dirPath)
	out := make([]os.DirEntry, 0, len(ents)+2)
	out = append(out, smbDotEntry{name: ".", path: dirPath})
	parent := filepath.Dir(dirPath)
	if parent == "" {
		parent = dirPath
	}
	out = append(out, smbDotEntry{name: "..", path: parent})
	out = append(out, ents...)
	return out
}

type smbDotEntry struct {
	name string
	path string
}

func (e smbDotEntry) Name() string               { return e.name }
func (e smbDotEntry) IsDir() bool                { return true }
func (e smbDotEntry) Type() os.FileMode          { return os.ModeDir }
func (e smbDotEntry) Info() (os.FileInfo, error) { return smbDotInfo{e}, nil }

type smbDotInfo struct{ smbDotEntry }

func (i smbDotInfo) Name() string       { return i.name }
func (i smbDotInfo) Size() int64        { return 0 }
func (i smbDotInfo) Mode() os.FileMode  { return os.ModeDir | 0o755 }
func (i smbDotInfo) ModTime() time.Time { return time.Now() }
func (i smbDotInfo) IsDir() bool        { return true }
func (i smbDotInfo) Sys() any           { return nil }

func (st *smbConnState) ensureRootHandle() {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.rootFID != 0 {
		if f, ok := st.files[st.rootFID]; ok && f != nil && f.isDir {
			st.lastFID = st.rootFID
			return
		}
	}
	st.nextFID++
	fid := st.nextFID
	st.files[fid] = &smbFile{path: st.root, isDir: true, listing: buildDirListing(st.root)}
	st.rootFID = fid
	st.lastFID = fid
}

func (st *smbConnState) queryInfo(req []byte) []byte {
	if len(req) < smb2HdrSize+40 {
		return st.statusOnly(req, smb2CmdQueryInfo, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	infoType := body[2]
	infoClass := body[3]
	fid := binary.LittleEndian.Uint64(body[24:32]) // FileId persistent @24
	// Windows/macOS 常在未 Create 时用 FileId=FF..FF 查文件系统信息
	if fid == ^uint64(0) {
		if st.rootFID != 0 {
			fid = st.rootFID
		} else if st.lastFID != 0 {
			fid = st.lastFID
		}
	}
	st.mu.Lock()
	f := st.files[fid]
	st.mu.Unlock()

	var info []byte
	switch infoType {
	case smb2InfoFilesystem:
		// 文件系统信息不依赖具体文件句柄
		info = encodeFsInfo(infoClass, st.share)
	case 3: // SMB2_0_INFO_SECURITY
		return st.statusOnly(req, smb2CmdQueryInfo, statusAccessDenied)
	default:
		if f == nil {
			log.Printf("gateway: SMB QueryInfo missing fid=%d type=%d class=%d", fid, infoType, infoClass)
			return st.statusOnly(req, smb2CmdQueryInfo, statusInvalidParam)
		}
		if f.isPipe {
			info = encodePipeFileInfo(infoClass)
		} else {
			fi, err := os.Stat(f.path)
			if err != nil {
				return st.statusOnly(req, smb2CmdQueryInfo, statusObjectNameNF)
			}
			info = encodeFileInfo(infoClass, fi)
		}
	}
	if info == nil {
		log.Printf("gateway: SMB QueryInfo unsupported type=%d class=%d pipe=%v", infoType, infoClass, f != nil && f.isPipe)
		return st.statusOnly(req, smb2CmdQueryInfo, statusNotSupported)
	}
	out := make([]byte, smb2HdrSize+8+len(info))
	copyHdr(out, req, smb2CmdQueryInfo, statusOK)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[2:4], uint16(smb2HdrSize+8))
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(info)))
	copy(out[smb2HdrSize+8:], info)
	return out
}

func encodePipeFileInfo(infoClass uint8) []byte {
	now := time.Now()
	switch infoClass {
	case fileBasicInformation:
		info := make([]byte, 40)
		fillFileTimes(info[0:32], pipeFileInfo{now})
		binary.LittleEndian.PutUint32(info[32:36], 0x80) // FILE_ATTRIBUTE_NORMAL
		return info
	case fileStandardInformation:
		info := make([]byte, 24)
		binary.LittleEndian.PutUint32(info[16:20], 1) // NumberOfLinks
		info[20] = 1                                 // DeletePending=0, Directory=0; set DeletePending unused
		return info
	case fileInternalInformation: // 6
		info := make([]byte, 8)
		return info
	case fileEaInformation: // 7
		info := make([]byte, 4)
		return info
	case fileNetworkOpenInformation:
		info := make([]byte, 56)
		fillFileTimes(info[0:32], pipeFileInfo{now})
		binary.LittleEndian.PutUint32(info[48:52], 0x80)
		return info
	case fileAttributeTagInformation: // 35
		info := make([]byte, 8)
		return info
	default:
		info := make([]byte, 56)
		fillFileTimes(info[0:32], pipeFileInfo{now})
		binary.LittleEndian.PutUint32(info[48:52], 0x80)
		return info
	}
}

// pipeFileInfo 仅用于 fillFileTimes 的 os.FileInfo 替身。
type pipeFileInfo struct{ t time.Time }

func (p pipeFileInfo) Name() string       { return "pipe" }
func (p pipeFileInfo) Size() int64        { return 0 }
func (p pipeFileInfo) Mode() os.FileMode  { return 0 }
func (p pipeFileInfo) ModTime() time.Time { return p.t }
func (p pipeFileInfo) IsDir() bool        { return false }
func (p pipeFileInfo) Sys() any           { return nil }

func encodeFileInfo(infoClass uint8, fi os.FileInfo) []byte {
	switch infoClass {
	case fileBasicInformation:
		info := make([]byte, 40)
		fillFileTimes(info[0:32], fi)
		binary.LittleEndian.PutUint32(info[32:36], fileAttrs(fi))
		return info
	case fileStandardInformation:
		info := make([]byte, 24)
		binary.LittleEndian.PutUint64(info[0:8], uint64(fi.Size()))
		binary.LittleEndian.PutUint64(info[8:16], uint64(fi.Size()))
		binary.LittleEndian.PutUint32(info[16:20], 1) // NumberOfLinks
		if fi.IsDir() {
			info[21] = 1 // Directory
		}
		return info
	case fileNetworkOpenInformation:
		info := make([]byte, 56)
		fillFileTimes(info[0:32], fi)
		binary.LittleEndian.PutUint64(info[32:40], uint64(fi.Size()))
		binary.LittleEndian.PutUint64(info[40:48], uint64(fi.Size()))
		binary.LittleEndian.PutUint32(info[48:52], fileAttrs(fi))
		return info
	default:
		// 默认按 FileNetworkOpenInformation，覆盖常见属性查询
		info := make([]byte, 56)
		fillFileTimes(info[0:32], fi)
		binary.LittleEndian.PutUint64(info[32:40], uint64(fi.Size()))
		binary.LittleEndian.PutUint64(info[40:48], uint64(fi.Size()))
		binary.LittleEndian.PutUint32(info[48:52], fileAttrs(fi))
		return info
	}
}

func encodeFsInfo(infoClass uint8, share string) []byte {
	switch infoClass {
	case 1: // FileFsVolumeInformation
		label := stringToUTF16Bytes(share)
		info := make([]byte, 18+len(label))
		binary.LittleEndian.PutUint64(info[0:8], timeToFiletime(time.Now()))
		binary.LittleEndian.PutUint32(info[8:12], 0x4e46534d) // serial 'NFSM'
		binary.LittleEndian.PutUint32(info[12:16], uint32(len(label)))
		info[16] = 0 // SupportsObjects
		copy(info[18:], label)
		return info
	case 3: // FileFsSizeInformation
		info := make([]byte, 24)
		binary.LittleEndian.PutUint64(info[0:8], 1<<30)  // TotalAllocationUnits
		binary.LittleEndian.PutUint64(info[8:16], 1<<29) // Available
		binary.LittleEndian.PutUint32(info[16:20], 1)    // SectorsPerUnit
		binary.LittleEndian.PutUint32(info[20:24], 512)  // BytesPerSector
		return info
	case 4: // FileFsDeviceInformation
		info := make([]byte, 8)
		binary.LittleEndian.PutUint32(info[0:4], 0x00000007) // FILE_DEVICE_DISK
		binary.LittleEndian.PutUint32(info[4:8], 0x00000020) // Characteristics
		return info
	case 5: // FileFsAttributeInformation
		name := stringToUTF16Bytes("NTFS")
		info := make([]byte, 12+len(name))
		// CASE_PRESERVED_NAMES|UNICODE_ON_DISK（勿误标 CASE_SENSITIVE，Finder 会异常）
		binary.LittleEndian.PutUint32(info[0:4], 0x00000002|0x00000004)
		binary.LittleEndian.PutUint32(info[4:8], 255)
		binary.LittleEndian.PutUint32(info[8:12], uint32(len(name)))
		copy(info[12:], name)
		return info
	case 7: // FileFsFullSizeInformation
		info := make([]byte, 32)
		binary.LittleEndian.PutUint64(info[0:8], 1<<30)
		binary.LittleEndian.PutUint64(info[8:16], 1<<29)
		binary.LittleEndian.PutUint64(info[16:24], 1<<29)
		binary.LittleEndian.PutUint32(info[24:28], 1)
		binary.LittleEndian.PutUint32(info[28:32], 512)
		return info
	default:
		return encodeFsInfo(5, share)
	}
}

// normalizeSMBPath 将 Create 路径规范为相对共享根的斜杠路径。
func normalizeSMBPath(name, share string) string {
	name = strings.ReplaceAll(name, `/`, `\`)
	name = strings.Trim(name, `\`)
	if name == "" || name == "." {
		return ""
	}
	parts := strings.Split(name, `\`)
	// 去掉误带的 server\share 或单独的 share 前缀（DFS/旧客户端）
	if len(parts) >= 2 && strings.EqualFold(parts[1], share) {
		parts = parts[2:]
	} else if len(parts) >= 1 && strings.EqualFold(parts[0], share) {
		parts = parts[1:]
	}
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			if len(cleaned) > 0 {
				cleaned = cleaned[:len(cleaned)-1]
			}
			continue
		}
		cleaned = append(cleaned, p)
	}
	return strings.Join(cleaned, "/")
}

func (st *smbConnState) setInfo(req []byte) []byte {
	// SET_INFO 固定头 32 字节（含 FileId），其后为 Buffer
	if len(req) < smb2HdrSize+32 {
		return st.statusOnly(req, smb2CmdSetInfo, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	infoType := body[2]
	infoClass := body[3]
	bufLen := binary.LittleEndian.Uint32(body[4:8])
	bufOff := binary.LittleEndian.Uint16(body[8:10])
	fid := binary.LittleEndian.Uint64(body[16:24])

	st.mu.Lock()
	f := st.files[fid]
	st.mu.Unlock()
	if f == nil {
		return st.statusOnly(req, smb2CmdSetInfo, statusInvalidParam)
	}
	if infoType != 0 && infoType != smb2InfoFile {
		return st.simpleOK(req, smb2CmdSetInfo, 2)
	}

	var buf []byte
	if bufLen > 0 {
		end := int(bufOff) + int(bufLen)
		if end > len(req) || int(bufOff) > len(req) {
			return st.statusOnly(req, smb2CmdSetInfo, statusInvalidParam)
		}
		buf = req[bufOff:end]
	}

	switch infoClass {
	case fileDispositionInformation:
		if len(buf) >= 1 && buf[0] != 0 {
			f.deleteOnClose = true
		} else {
			f.deleteOnClose = false
		}
		return st.simpleOK(req, smb2CmdSetInfo, 2)
	case fileRenameInformation:
		return st.renameViaSetInfo(req, f, buf)
	case fileEndOfFileInformation:
		if len(buf) >= 8 && f.f != nil {
			newSize := int64(binary.LittleEndian.Uint64(buf[0:8]))
			if err := f.f.Truncate(newSize); err != nil {
				return st.statusOnly(req, smb2CmdSetInfo, statusAccessDenied)
			}
		}
		return st.simpleOK(req, smb2CmdSetInfo, 2)
	default:
		// BasicInformation 等：接受但不改属性
		return st.simpleOK(req, smb2CmdSetInfo, 2)
	}
}

func (st *smbConnState) renameViaSetInfo(req []byte, f *smbFile, buf []byte) []byte {
	// FILE_RENAME_INFORMATION_TYPE_2
	if len(buf) < 20 {
		return st.statusOnly(req, smb2CmdSetInfo, statusInvalidParam)
	}
	replace := buf[0] != 0
	nameLen := binary.LittleEndian.Uint32(buf[16:20])
	if 20+int(nameLen) > len(buf) {
		return st.statusOnly(req, smb2CmdSetInfo, statusInvalidParam)
	}
	newName := utf16BytesToString(buf[20 : 20+nameLen])
	newName = normalizeSMBPath(newName, st.share)
	newFull := filepath.Join(st.root, filepath.FromSlash(newName))
	if !underRoot(st.root, newFull) {
		return st.statusOnly(req, smb2CmdSetInfo, statusAccessDenied)
	}
	if _, err := os.Stat(newFull); err == nil {
		if !replace {
			return st.statusOnly(req, smb2CmdSetInfo, statusObjectNameCollision)
		}
		if filepath.Clean(newFull) != filepath.Clean(f.path) {
			if err := os.RemoveAll(newFull); err != nil {
				return st.statusOnly(req, smb2CmdSetInfo, statusAccessDenied)
			}
		}
	} else if !os.IsNotExist(err) {
		return st.statusOnly(req, smb2CmdSetInfo, statusAccessDenied)
	}
	if f.f != nil {
		_ = f.f.Close()
		f.f = nil
	}
	if err := os.Rename(f.path, newFull); err != nil {
		return st.statusOnly(req, smb2CmdSetInfo, statusAccessDenied)
	}
	f.path = newFull
	return st.simpleOK(req, smb2CmdSetInfo, 2)
}

func underRoot(root, path string) bool {
	absRoot, err1 := filepath.Abs(root)
	absPath, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil {
		return false
	}
	return rel == "." || !strings.HasPrefix(rel, "..")
}

func fileAttrs(fi os.FileInfo) uint32 {
	if fi.IsDir() {
		return 0x10 // DIRECTORY
	}
	attr := uint32(0x20) // ARCHIVE（Windows/macOS 常规文件）
	if fi.Mode()&0o200 == 0 {
		attr |= 0x01 // READONLY
	}
	return attr
}

func fillFileTimes(b []byte, fi os.FileInfo) {
	// FILETIME: 100-ns intervals since 1601
	mtime := timeToFiletime(fi.ModTime())
	binary.LittleEndian.PutUint64(b[0:8], mtime)  // Creation
	binary.LittleEndian.PutUint64(b[8:16], mtime) // LastAccess
	binary.LittleEndian.PutUint64(b[16:24], mtime)
	binary.LittleEndian.PutUint64(b[24:32], mtime)
	if len(b) >= 40 {
		// size fields elsewhere
		_ = fs.FileMode(0)
	}
}

func timeToFiletime(t time.Time) uint64 {
	// Unix(0) = 116444736000000000 FILETIME
	return uint64(t.UnixNano()/100 + 116444736000000000)
}

func utf16BytesToString(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

func stringToUTF16Bytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}
