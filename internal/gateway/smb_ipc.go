package gateway

import (
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"os"
	"strings"
	"time"
)

const (
	fsctlPipeTransceive        = 0x0011C017
	fsctlValidateNegotiateInfo = 0x00140204
	fsctlDFSGetReferrals       = 0x00060194
	fsctlDFSGetReferralsEx     = 0x000601B0
	fsctlSrvRequestResumeKey   = 0x00140078
	fsctlSrvCopychunk          = 0x001440F2
	fsctlSrvCopychunkWrite     = 0x001480F2
)

func (st *smbConnState) createPipe(req []byte, name string) []byte {
	pipe := strings.TrimPrefix(strings.ReplaceAll(name, `/`, `\`), `\`)
	pipe = strings.ToLower(pipe)
	if pipe != "srvsvc" && pipe != "lsarpc" && pipe != "wkssvc" {
		return st.statusOnly(req, smb2CmdCreate, statusObjectNameNF)
	}
	st.mu.Lock()
	st.nextFID++
	fid := st.nextFID
	st.files[fid] = &smbFile{isPipe: true, pipeName: pipe}
	st.lastFID = fid
	st.mu.Unlock()

	out := make([]byte, smb2HdrSize+88)
	copyHdr(out, req, smb2CmdCreate, statusOK)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 89)
	binary.LittleEndian.PutUint32(b[4:8], 1) // FILE_OPENED
	ft := timeToFiletime(time.Now())
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(b[8+i*8:16+i*8], ft)
	}
	binary.LittleEndian.PutUint32(b[56:60], 0x80) // FILE_ATTRIBUTE_NORMAL
	binary.LittleEndian.PutUint64(b[64:72], fid)
	binary.LittleEndian.PutUint64(b[72:80], fid)
	return out
}

func (st *smbConnState) ioctl(req []byte) []byte {
	// MS-SMB2 IOCTL request: StructureSize@0, CtlCode@4, FileId@8,
	// InputOffset@24, InputCount@28, MaxOutputResponse@44, Flags@48
	if len(req) < smb2HdrSize+56 {
		return st.statusOnly(req, smb2CmdIoctl, statusInvalidParam)
	}
	body := req[smb2HdrSize:]
	ctl := binary.LittleEndian.Uint32(body[4:8])
	fid := binary.LittleEndian.Uint64(body[8:16])
	inOff := binary.LittleEndian.Uint32(body[24:28])
	inLen := binary.LittleEndian.Uint32(body[28:32])
	maxOut := binary.LittleEndian.Uint32(body[44:48])
	if maxOut == 0 {
		maxOut = 65536
	}

	switch ctl {
	case fsctlValidateNegotiateInfo:
		return st.ioctlValidateNegotiate(req, ctl, fid, maxOut)
	case fsctlDFSGetReferrals, fsctlDFSGetReferralsEx:
		// 非 DFS 共享：Windows 需要此状态，否则可能报「找不到网络名」
		return st.statusOnly(req, smb2CmdIoctl, statusFsDriverRequired)
	case fsctlSrvRequestResumeKey:
		return st.ioctlResumeKey(req, ctl, fid, maxOut)
	case fsctlSrvCopychunk, fsctlSrvCopychunkWrite:
		return st.ioctlCopyChunk(req, ctl, fid, inOff, inLen, maxOut)
	case fsctlPipeTransceive:
		// handled below
	default:
		log.Printf("gateway: SMB IOCTL unsupported ctl=0x%08x fid=%d", ctl, fid)
		return st.statusOnly(req, smb2CmdIoctl, statusNotSupported)
	}

	st.mu.Lock()
	f := st.files[fid]
	st.mu.Unlock()
	if f == nil || !f.isPipe {
		return st.statusOnly(req, smb2CmdIoctl, statusNotSupported)
	}
	if inOff == 0 || inLen == 0 || int(inOff)+int(inLen) > len(req) {
		return st.statusOnly(req, smb2CmdIoctl, statusInvalidParam)
	}
	inBlob := req[inOff : inOff+inLen]
	outBlob := st.handlePipeRPC(f, inBlob)
	if outBlob == nil {
		return st.statusOnly(req, smb2CmdIoctl, statusNotSupported)
	}
	if uint32(len(outBlob)) > maxOut {
		outBlob = outBlob[:maxOut]
	}
	return st.ioctlOK(req, ctl, fid, outBlob)
}

func (st *smbConnState) ioctlResumeKey(req []byte, ctl uint32, fid uint64, maxOut uint32) []byte {
	// ResumeKey(24) + ContextLength(4) = 28
	outBlob := make([]byte, 28)
	binary.LittleEndian.PutUint64(outBlob[0:8], fid)
	binary.LittleEndian.PutUint64(outBlob[8:16], fid)
	binary.LittleEndian.PutUint64(outBlob[16:24], uint64(st.sessionID))
	if uint32(len(outBlob)) > maxOut {
		return st.statusOnly(req, smb2CmdIoctl, statusBufferOverflow)
	}
	return st.ioctlOK(req, ctl, fid, outBlob)
}

// ioctlCopyChunk 实现 FSCTL_SRV_COPYCHUNK / COPYCHUNK_WRITE（Finder/Win 同共享内复制）。
func (st *smbConnState) ioctlCopyChunk(req []byte, ctl uint32, dstFID uint64, inOff, inLen, maxOut uint32) []byte {
	if inOff == 0 || inLen < 32 || int(inOff)+int(inLen) > len(req) {
		return st.statusOnly(req, smb2CmdIoctl, statusInvalidParam)
	}
	in := req[inOff : inOff+inLen]
	srcFID := binary.LittleEndian.Uint64(in[0:8])
	chunkCount := binary.LittleEndian.Uint32(in[24:28])
	if chunkCount == 0 || chunkCount > 256 {
		return st.statusOnly(req, smb2CmdIoctl, statusInvalidParam)
	}
	need := 32 + int(chunkCount)*24
	if len(in) < need {
		return st.statusOnly(req, smb2CmdIoctl, statusInvalidParam)
	}

	st.mu.Lock()
	src := st.files[srcFID]
	dst := st.files[dstFID]
	st.mu.Unlock()
	if src == nil || src.isDir || src.isPipe {
		log.Printf("gateway: SMB CopyChunk bad source fid=%d", srcFID)
		return st.statusOnly(req, smb2CmdIoctl, statusObjectNameNF)
	}
	if dst == nil || dst.isDir || dst.isPipe {
		log.Printf("gateway: SMB CopyChunk bad dest fid=%d", dstFID)
		return st.statusOnly(req, smb2CmdIoctl, statusInvalidParam)
	}

	srcFile := src.f
	dstFile := dst.f
	var srcOwned, dstOwned bool
	if srcFile == nil {
		f, err := os.Open(src.path)
		if err != nil {
			return st.statusOnly(req, smb2CmdIoctl, statusAccessDenied)
		}
		srcFile = f
		srcOwned = true
	}
	if dstFile == nil {
		f, err := os.OpenFile(dst.path, os.O_RDWR, 0)
		if err != nil {
			if srcOwned {
				_ = srcFile.Close()
			}
			return st.statusOnly(req, smb2CmdIoctl, statusAccessDenied)
		}
		dstFile = f
		dstOwned = true
	}
	if srcOwned {
		defer srcFile.Close()
	}
	if dstOwned {
		defer dstFile.Close()
	}

	const maxChunk = 1 << 20 // 1 MiB，与常见服务端上限一致
	var (
		chunksWritten     uint32
		totalBytesWritten uint32
		chunkBytesPartial uint32
	)
	buf := make([]byte, maxChunk)
	for i := uint32(0); i < chunkCount; i++ {
		off := 32 + int(i)*24
		srcOff := binary.LittleEndian.Uint64(in[off : off+8])
		dstOff := binary.LittleEndian.Uint64(in[off+8 : off+16])
		length := binary.LittleEndian.Uint32(in[off+16 : off+20])
		if length == 0 || length > maxChunk {
			chunkBytesPartial = maxChunk
			return st.ioctlCopyChunkFail(req, ctl, dstFID, chunksWritten, chunkBytesPartial, totalBytesWritten, maxOut)
		}
		remaining := length
		curSrc, curDst := int64(srcOff), int64(dstOff)
		for remaining > 0 {
			n := int(remaining)
			if n > len(buf) {
				n = len(buf)
			}
			nr, err := srcFile.ReadAt(buf[:n], curSrc)
			if nr <= 0 {
				if err == io.EOF {
					return st.ioctlCopyChunkFail(req, ctl, dstFID, chunksWritten, 0, totalBytesWritten, maxOut)
				}
				return st.statusOnly(req, smb2CmdIoctl, statusAccessDenied)
			}
			nw, werr := dstFile.WriteAt(buf[:nr], curDst)
			if werr != nil || nw != nr {
				return st.statusOnly(req, smb2CmdIoctl, statusAccessDenied)
			}
			curSrc += int64(nr)
			curDst += int64(nr)
			remaining -= uint32(nr)
			totalBytesWritten += uint32(nr)
		}
		chunksWritten++
	}
	log.Printf("gateway: SMB CopyChunk ok src=%d dst=%d chunks=%d bytes=%d", srcFID, dstFID, chunksWritten, totalBytesWritten)
	return st.ioctlCopyChunkOK(req, ctl, dstFID, chunksWritten, 0, totalBytesWritten, maxOut)
}

func (st *smbConnState) ioctlCopyChunkOK(req []byte, ctl uint32, fid uint64, chunks, chunkBytes, total uint32, maxOut uint32) []byte {
	outBlob := make([]byte, 12)
	binary.LittleEndian.PutUint32(outBlob[0:4], chunks)
	binary.LittleEndian.PutUint32(outBlob[4:8], chunkBytes)
	binary.LittleEndian.PutUint32(outBlob[8:12], total)
	if maxOut > 0 && uint32(len(outBlob)) > maxOut {
		return st.statusOnly(req, smb2CmdIoctl, statusBufferOverflow)
	}
	return st.ioctlOK(req, ctl, fid, outBlob)
}

func (st *smbConnState) ioctlCopyChunkFail(req []byte, ctl uint32, fid uint64, chunks, chunkBytes, total, maxOut uint32) []byte {
	// 部分失败时仍带回已写统计（MS-SMB2）
	outBlob := make([]byte, 12)
	binary.LittleEndian.PutUint32(outBlob[0:4], chunks)
	binary.LittleEndian.PutUint32(outBlob[4:8], chunkBytes)
	binary.LittleEndian.PutUint32(outBlob[8:12], total)
	out := make([]byte, smb2HdrSize+48+len(outBlob))
	copyHdr(out, req, smb2CmdIoctl, statusInvalidParam)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 49)
	binary.LittleEndian.PutUint32(b[4:8], ctl)
	binary.LittleEndian.PutUint64(b[8:16], fid)
	outOff := uint32(smb2HdrSize + 48)
	binary.LittleEndian.PutUint32(b[32:36], outOff)
	binary.LittleEndian.PutUint32(b[36:40], uint32(len(outBlob)))
	copy(out[smb2HdrSize+48:], outBlob)
	_ = maxOut
	return out
}

func (st *smbConnState) ioctlValidateNegotiate(req []byte, ctl uint32, fid uint64, maxOut uint32) []byte {
	// VALIDATE_NEGOTIATE_INFO Response: Caps(4)+Guid(16)+SecurityMode(2)+Dialect(2)
	dialect := st.dialect
	if dialect == 0 {
		dialect = 0x0210
	}
	outBlob := make([]byte, 24)
	binary.LittleEndian.PutUint32(outBlob[0:4], 0) // Capabilities（与协商一致）
	copy(outBlob[4:20], []byte("NextFileSMB2GUID!!"))
	binary.LittleEndian.PutUint16(outBlob[20:22], 0x0001) // SecurityMode SIGNING_ENABLED
	binary.LittleEndian.PutUint16(outBlob[22:24], dialect)
	if uint32(len(outBlob)) > maxOut {
		return st.statusOnly(req, smb2CmdIoctl, statusBufferOverflow)
	}
	return st.ioctlOK(req, ctl, fid, outBlob)
}

func (st *smbConnState) ioctlOK(req []byte, ctl uint32, fid uint64, outBlob []byte) []byte {
	out := make([]byte, smb2HdrSize+48+len(outBlob))
	copyHdr(out, req, smb2CmdIoctl, statusOK)
	b := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(b[0:2], 49)
	binary.LittleEndian.PutUint32(b[4:8], ctl)
	binary.LittleEndian.PutUint64(b[8:16], fid)
	binary.LittleEndian.PutUint64(b[16:24], 0)
	binary.LittleEndian.PutUint32(b[24:28], 0)
	binary.LittleEndian.PutUint32(b[28:32], 0)
	outOff := uint32(smb2HdrSize + 48)
	binary.LittleEndian.PutUint32(b[32:36], outOff)
	binary.LittleEndian.PutUint32(b[36:40], uint32(len(outBlob)))
	binary.LittleEndian.PutUint32(b[40:44], 0)
	copy(out[smb2HdrSize+48:], outBlob)
	return out
}

func (st *smbConnState) handlePipeRPC(f *smbFile, in []byte) []byte {
	if len(in) < 16 {
		return nil
	}
	// DCE/RPC PDU type @ offset 2: 0x0b=bind, 0x00=request
	ptype := in[2]
	switch ptype {
	case 0x0b: // bind
		f.rpcBound = true
		return rpcBindAck(in)
	case 0x00: // request
		if !f.rpcBound && f.pipeName != "srvsvc" {
			return nil
		}
		if f.pipeName != "srvsvc" {
			return rpcFault(in, 0x1c010003) // nca_s_fault_op_rng_error-ish
		}
		return st.rpcNetrShareEnum(in)
	default:
		return nil
	}
}

func rpcBindAck(bindReq []byte) []byte {
	callID := uint32(1)
	if len(bindReq) >= 12 {
		callID = binary.LittleEndian.Uint32(bindReq[12:16])
	}
	nCtx := 1
	if len(bindReq) >= 25 {
		nCtx = int(bindReq[24])
		if nCtx < 1 {
			nCtx = 1
		}
		if nCtx > 8 {
			nCtx = 8
		}
	}

	hdr := make([]byte, 16)
	hdr[0] = 5    // RPC version
	hdr[1] = 0    // minor
	hdr[2] = 0x0c // bind_ack
	hdr[3] = 0x03 // PFC flags: first|last
	copy(hdr[4:8], []byte{0x10, 0x00, 0x00, 0x00}) // LE data rep（不可用 PutUint32(0x10000000)）
	binary.LittleEndian.PutUint16(hdr[10:12], 0)    // auth len
	binary.LittleEndian.PutUint32(hdr[12:16], callID)

	body := new(bytes.Buffer)
	_ = binary.Write(body, binary.LittleEndian, uint16(4280)) // max_xmit
	_ = binary.Write(body, binary.LittleEndian, uint16(4280)) // max_recv
	_ = binary.Write(body, binary.LittleEndian, uint32(1))    // assoc_group
	addr := []byte("\\PIPE\\srvsvc\x00")
	_ = binary.Write(body, binary.LittleEndian, uint16(len(addr)))
	body.Write(addr)
	for body.Len()%4 != 0 {
		body.WriteByte(0)
	}
	body.WriteByte(byte(nCtx)) // n_results must match bind contexts
	body.WriteByte(0)
	body.WriteByte(0)
	body.WriteByte(0)
	ndr := []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
	for i := 0; i < nCtx; i++ {
		if i == 0 {
			_ = binary.Write(body, binary.LittleEndian, uint16(0)) // acceptance
			_ = binary.Write(body, binary.LittleEndian, uint16(0))
			body.Write(ndr)
			_ = binary.Write(body, binary.LittleEndian, uint32(2)) // syntax ver
		} else {
			// 拒绝额外 context（如 bind-time feature / NDR64）
			_ = binary.Write(body, binary.LittleEndian, uint16(2)) // provider_rejection
			_ = binary.Write(body, binary.LittleEndian, uint16(1)) // abstract_syntax_not_supported
			body.Write(make([]byte, 16))
			_ = binary.Write(body, binary.LittleEndian, uint32(0))
		}
	}

	frag := append(hdr, body.Bytes()...)
	binary.LittleEndian.PutUint16(frag[8:10], uint16(len(frag)))
	return frag
}

func rpcFault(req []byte, status uint32) []byte {
	callID := uint32(1)
	if len(req) >= 12 {
		callID = binary.LittleEndian.Uint32(req[12:16])
	}
	out := make([]byte, 24)
	out[0], out[1], out[2], out[3] = 5, 0, 0x03, 0x03 // fault
	copy(out[4:8], []byte{0x10, 0x00, 0x00, 0x00})
	binary.LittleEndian.PutUint16(out[8:10], 24)
	binary.LittleEndian.PutUint32(out[12:16], callID)
	binary.LittleEndian.PutUint32(out[20:24], status)
	return out
}

func (st *smbConnState) rpcNetrShareEnum(req []byte) []byte {
	callID := uint32(1)
	if len(req) >= 12 {
		callID = binary.LittleEndian.Uint32(req[12:16])
	}
	opnum := uint16(0)
	if len(req) >= 24 {
		opnum = binary.LittleEndian.Uint16(req[22:24])
	}
	// NetrShareEnum = 15
	if opnum != 15 {
		return rpcFault(req, 0x1c010002)
	}

	shareName := st.share
	if shareName == "" {
		shareName = "nextfile"
	}
	stub := encodeNetrShareEnumOK(shareName, "NextFile")

	out := make([]byte, 24+stub.Len())
	out[0], out[1], out[2], out[3] = 5, 0, 0x02, 0x03 // response
	copy(out[4:8], []byte{0x10, 0x00, 0x00, 0x00})
	binary.LittleEndian.PutUint16(out[8:10], uint16(len(out)))
	binary.LittleEndian.PutUint32(out[12:16], callID)
	binary.LittleEndian.PutUint32(out[16:20], uint32(stub.Len())) // alloc hint
	binary.LittleEndian.PutUint16(out[20:22], 0)                  // context
	binary.LittleEndian.PutUint16(out[22:24], 0)                  // cancel count / reserved
	copy(out[24:], stub.Bytes())
	return out
}

func writeNDRString(buf *bytes.Buffer, utf16 []byte) {
	// max_count, offset, actual_count in uint16 chars
	nChars := uint32(len(utf16) / 2)
	_ = binary.Write(buf, binary.LittleEndian, nChars)
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(buf, binary.LittleEndian, nChars)
	buf.Write(utf16)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func encodeNetrShareEnumOK(shareName, remark string) *bytes.Buffer {
	nameUTF16 := stringToUTF16Bytes(shareName + "\x00")
	remarkUTF16 := stringToUTF16Bytes(remark + "\x00")
	b := new(bytes.Buffer)
	// SHARE_ENUM_STRUCT: Level + [switch_is] union arm.
	// Samba NDR 会再读一趟 discriminant，需在 Level 后重复写入 switch=1。
	_ = binary.Write(b, binary.LittleEndian, uint32(1)) // Level
	_ = binary.Write(b, binary.LittleEndian, uint32(1)) // union switch (SHARE_INFO_1)
	_ = binary.Write(b, binary.LittleEndian, uint32(0x00020000)) // CTR*
	_ = binary.Write(b, binary.LittleEndian, uint32(1))          // EntriesRead
	_ = binary.Write(b, binary.LittleEndian, uint32(0x00020004)) // Buffer*
	_ = binary.Write(b, binary.LittleEndian, uint32(1))          // max_count
	_ = binary.Write(b, binary.LittleEndian, uint32(0x00020008)) // netname*
	_ = binary.Write(b, binary.LittleEndian, uint32(0))          // STYPE_DISKTREE
	_ = binary.Write(b, binary.LittleEndian, uint32(0x0002000c)) // remark*
	writeNDRString(b, nameUTF16)
	writeNDRString(b, remarkUTF16)
	_ = binary.Write(b, binary.LittleEndian, uint32(1)) // TotalEntries
	_ = binary.Write(b, binary.LittleEndian, uint32(0)) // ResumeHandle* NULL
	_ = binary.Write(b, binary.LittleEndian, uint32(0)) // WERROR_SUCCESS
	return b
}
