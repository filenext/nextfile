package gateway

import (
	"bytes"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"log"
	"strings"
	"time"
)

// parseNTLMType3 从 SPNEGO/裸 NTLM Type3 中解析用户名、域、NtChallengeResponse、EncryptedSessionKey。
func parseNTLMType3(blob []byte) (user, domain string, ntResp, encSK []byte, ok bool) {
	i := bytes.Index(blob, []byte("NTLMSSP\x00"))
	if i < 0 || i+64 > len(blob) {
		return "", "", nil, nil, false
	}
	msg := blob[i:]
	if binary.LittleEndian.Uint32(msg[8:12]) != 3 {
		return "", "", nil, nil, false
	}
	readSec := func(lenOff, offOff int) []byte {
		l := int(binary.LittleEndian.Uint16(msg[lenOff : lenOff+2]))
		o := int(binary.LittleEndian.Uint32(msg[offOff : offOff+4]))
		if l <= 0 || o < 0 || o+l > len(msg) {
			return nil
		}
		return msg[o : o+l]
	}
	ntResp = readSec(20, 24)
	domain = utf16BytesToString(readSec(28, 32))
	user = utf16BytesToString(readSec(36, 40))
	encSK = readSec(52, 56)
	user = strings.Trim(user, "\x00")
	domain = strings.Trim(domain, "\x00")
	if user == "" || len(ntResp) < 16 {
		return "", "", nil, nil, false
	}
	return user, domain, ntResp, encSK, true
}

func (st *smbConnState) buildNTLMType2() []byte {
	if st.challenge == [8]byte{} {
		_, _ = rand.Read(st.challenge[:])
	}
	// UNICODE|REQUEST_TARGET|NTLM|SIGN|TARGET_TYPE_SERVER|EXTENDED_SESSIONSECURITY|
	// TARGET_INFO|KEY_EXCH|VERSION|128|56 — KEY_EXCH 时 Type3 带随机会话密钥
	const flags = uint32(0xE28A0215)
	// Nb 名用短主机；DNS 名用常见访问名，便于 Windows 接受挑战
	targetName := stringToUTF16Bytes("NEXTFILE")
	targetInfo := buildNTLMTargetInfo("NEXTFILE", "NEXTFILE", "nextfile.im-erp.com", "im-erp.com")
	version := []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f}

	off := 56
	buf := make([]byte, off+len(targetName)+len(targetInfo))
	copy(buf[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(buf[8:12], 2)
	binary.LittleEndian.PutUint32(buf[20:24], flags)
	copy(buf[24:32], st.challenge[:])
	copy(buf[48:56], version)

	binary.LittleEndian.PutUint16(buf[12:14], uint16(len(targetName)))
	binary.LittleEndian.PutUint16(buf[14:16], uint16(len(targetName)))
	binary.LittleEndian.PutUint32(buf[16:20], uint32(off))
	copy(buf[off:], targetName)
	off += len(targetName)

	binary.LittleEndian.PutUint16(buf[40:42], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint16(buf[42:44], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint32(buf[44:48], uint32(off))
	copy(buf[off:], targetInfo)
	return buf
}

func buildNTLMTargetInfo(nbComputer, nbDomain, dnsComputer, dnsDomain string) []byte {
	var b []byte
	appendAV := func(id uint16, raw []byte) {
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], id)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(raw)))
		b = append(b, hdr[:]...)
		b = append(b, raw...)
	}
	appendAV(1, stringToUTF16Bytes(nbComputer)) // NbComputerName
	appendAV(2, stringToUTF16Bytes(nbDomain))   // NbDomainName
	appendAV(3, stringToUTF16Bytes(dnsComputer)) // DnsComputerName
	appendAV(4, stringToUTF16Bytes(dnsDomain))   // DnsDomainName
	// MsvAvTimestamp (FILETIME) — Windows NTLMv2 常用
	var ts [8]byte
	ft := uint64(time.Now().UnixNano()/100 + 116444736000000000)
	binary.LittleEndian.PutUint64(ts[:], ft)
	appendAV(7, ts[:])
	appendAV(0, nil) // EOL
	return b
}

func asn1Len(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func asn1Wrap(tag byte, content []byte) []byte {
	l := asn1Len(len(content))
	out := make([]byte, 1+len(l)+len(content))
	out[0] = tag
	copy(out[1:], l)
	copy(out[1+len(l):], content)
	return out
}

// buildSPNEGONegTokenInitNTLM Negotiate 响应里广告仅 NTLMSSP，
// 促使 Windows/macOS 在 SessionSetup 提供 NTLM（而非只发 Kerberos 后放弃）。
func buildSPNEGONegTokenInitNTLM() []byte {
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	spnegoOID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	mechList := asn1Wrap(0x30, ntlmOID)
	mechTypes := asn1Wrap(0xa0, mechList)
	negInit := asn1Wrap(0x30, mechTypes)
	negToken := asn1Wrap(0xa0, negInit) // CHOICE negTokenInit [0]
	return asn1Wrap(0x60, append(spnegoOID, negToken...))
}

func (st *smbConnState) buildSPNEGONTLMType2() []byte {
	ntlm := st.buildNTLMType2()
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	var inner []byte
	inner = append(inner, asn1Wrap(0xa0, []byte{0x0a, 0x01, 0x01})...) // accept-incomplete
	inner = append(inner, asn1Wrap(0xa1, ntlmOID)...)
	inner = append(inner, asn1Wrap(0xa2, asn1Wrap(0x04, ntlm))...)
	return asn1Wrap(0xa1, asn1Wrap(0x30, inner)) // CHOICE negTokenResp [1]
}

func (st *smbConnState) sessionSetup(req []byte) []byte {
	secBlob := sessionSetupSecBlob(req)
	body := req[smb2HdrSize:]
	sessFlags := byte(0)
	if len(body) > 2 {
		sessFlags = body[2]
	}
	// 多通道 Session Bind：本实现不支持，直接拒绝以免干扰主会话
	if sessFlags&0x01 != 0 {
		log.Printf("gateway: SMB SessionSetup BIND rejected")
		return st.statusOnly(req, smb2CmdSessionSetup, statusNotSupported)
	}

	if isNTLMType3(secBlob) {
		return st.sessionSetupType3(req, secBlob)
	}

	head := secBlob
	if len(head) > 48 {
		head = head[:48]
	}
	if st.sessionID == 0 {
		log.Printf("gateway: SMB SessionSetup init len=%d hasNTLM=%v head=%s",
			len(secBlob), bytes.Contains(secBlob, []byte("NTLMSSP")), hex.EncodeToString(head))
	} else if len(secBlob) > 0 {
		// 已发过 Type2 却仍不是 Type3（常见：Windows Kerberos SPNEGO）
		log.Printf("gateway: SMB SessionSetup expected Type3, got len=%d head=%s", len(secBlob), hex.EncodeToString(head))
	}

	if st.sessionID == 0 {
		st.sessionID = 1
	}
	// challenge 只生成一次，避免二次 SessionSetup 换挑战导致 Type3 校验失败
	if st.challenge == [8]byte{} {
		_, _ = rand.Read(st.challenge[:])
	}
	token := st.buildSPNEGONTLMType2()
	out := make([]byte, smb2HdrSize+8+len(token))
	copyHdr(out, req, smb2CmdSessionSetup, statusMoreProcessing)
	binary.LittleEndian.PutUint64(out[40:48], st.sessionID)
	bodyOut := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(bodyOut[0:2], 9)
	binary.LittleEndian.PutUint16(bodyOut[2:4], 0)
	binary.LittleEndian.PutUint16(bodyOut[4:6], uint16(smb2HdrSize+8))
	binary.LittleEndian.PutUint16(bodyOut[6:8], uint16(len(token)))
	copy(out[smb2HdrSize+8:], token)
	return out
}

func (st *smbConnState) sessionSetupType3(req, secBlob []byte) []byte {
	user, domain, ntResp, encSK, ok := parseNTLMType3(secBlob)

	var sessionKey []byte
	if st.fs != nil {
		if !ok {
			log.Printf("gateway: SMB SessionSetup bad Type3")
			return st.statusOnly(req, smb2CmdSessionSetup, statusLogonFailure)
		}
		sess, key, err := st.fs.AuthenticateNTLM(user, domain, st.challenge[:], ntResp)
		if err != nil {
			log.Printf("gateway: SMB auth failed user=%q", user)
			return st.statusOnly(req, smb2CmdSessionSetup, statusLogonFailure)
		}
		st.sess = sess
		sessionKey = key
		// Type3 EncryptedRandomSessionKey → ExportedSessionKey（SMB 签名密钥材料）
		if len(encSK) >= 16 && len(sessionKey) >= 16 {
			c, err := rc4.NewCipher(sessionKey[:16])
			if err == nil {
				out := make([]byte, len(encSK))
				c.XORKeyStream(out, encSK)
				if len(out) > 16 {
					out = out[:16]
				}
				sessionKey = out
				log.Printf("gateway: SMB auth ok user=%q dialect=0x%04x keyexch=%d", user, st.dialect, len(encSK))
			} else {
				log.Printf("gateway: SMB auth ok user=%q dialect=0x%04x", user, st.dialect)
			}
		} else {
			log.Printf("gateway: SMB auth ok user=%q dialect=0x%04x encsk=%d", user, st.dialect, len(encSK))
		}
	} else if !ok {
		// 单测 / 无 FS：匿名或畸形 Type3 按 Guest 放行
		log.Printf("gateway: SMB SessionSetup guest (no FS)")
	}

	if st.sessionID == 0 {
		st.sessionID = 1
	}
	if len(sessionKey) >= 16 {
		st.signingKey = deriveSMBSigningKey(st.dialect, sessionKey)
	}

	token := buildSPNEGOAcceptCompleted()
	out := make([]byte, smb2HdrSize+8+len(token))
	copyHdr(out, req, smb2CmdSessionSetup, statusOK)
	binary.LittleEndian.PutUint64(out[40:48], st.sessionID)
	body := out[smb2HdrSize:]
	binary.LittleEndian.PutUint16(body[0:2], 9)
	flags := uint16(0)
	if st.fs == nil || len(sessionKey) == 0 {
		flags = 1 // Guest：客户端不强制校验签名
	}
	binary.LittleEndian.PutUint16(body[2:4], flags)
	binary.LittleEndian.PutUint16(body[4:6], uint16(smb2HdrSize+8))
	binary.LittleEndian.PutUint16(body[6:8], uint16(len(token)))
	copy(out[smb2HdrSize+8:], token)
	return out
}

func deriveSMBSigningKey(dialect uint16, sessionBaseKey []byte) []byte {
	if dialect == 0x0202 || dialect == 0x0210 {
		if len(sessionBaseKey) > 16 {
			return sessionBaseKey[:16]
		}
		return append([]byte(nil), sessionBaseKey...)
	}
	// 3.0 / 3.0.2 / 3.1.1（无 preauth 时用 3.0 公式；优先协商到 3.0.2）
	return smb3SigningKey(sessionBaseKey)
}

func sessionSetupSecBlob(req []byte) []byte {
	// MS-SMB2 SESSION_SETUP request: SecurityBufferOffset@12, Length@14（body 相对）
	if len(req) < smb2HdrSize+16 {
		return nil
	}
	body := req[smb2HdrSize:]
	off := binary.LittleEndian.Uint16(body[12:14])
	length := binary.LittleEndian.Uint16(body[14:16])
	if off == 0 || length == 0 || int(off)+int(length) > len(req) {
		return nil
	}
	return req[off : off+length]
}

func isNTLMType3(blob []byte) bool {
	i := bytes.Index(blob, []byte("NTLMSSP\x00"))
	if i < 0 || i+12 > len(blob) {
		return false
	}
	return blob[i+8] == 3
}
