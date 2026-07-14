package gateway

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// smb3SigningKey 从 NTLM SessionBaseKey 派生 SMB 3.0/3.0.2 SigningKey（AES-128-CMAC）。
func smb3SigningKey(sessionBaseKey []byte) []byte {
	label := []byte("SMB2AESCMAC\x00")
	context := []byte("SmbSign\x00")
	return sp800108Counter(sessionBaseKey, label, context, 128)
}

// sp800108Counter NIST SP800-108 KDF in Counter Mode, HMAC-SHA256, r=32, L bits.
func sp800108Counter(key, label, context []byte, bits uint32) []byte {
	mac := hmac.New(sha256.New, key)
	_ = binary.Write(mac, binary.BigEndian, uint32(1))
	mac.Write(label)
	mac.Write([]byte{0x00})
	mac.Write(context)
	_ = binary.Write(mac, binary.BigEndian, bits)
	sum := mac.Sum(nil)
	n := int(bits / 8)
	if n > len(sum) {
		n = len(sum)
	}
	return sum[:n]
}

func (st *smbConnState) signPacket(pkt []byte) {
	if len(st.signingKey) == 0 || len(pkt) < smb2HdrSize {
		return
	}
	offset := 0
	for offset+smb2HdrSize <= len(pkt) {
		msg := pkt[offset:]
		next := int(binary.LittleEndian.Uint32(msg[20:24]))
		var end int
		if next != 0 {
			end = next
		} else {
			end = len(msg)
		}
		one := msg[:end]
		// zero signature, set SIGNED flag
		flags := binary.LittleEndian.Uint32(one[16:20])
		binary.LittleEndian.PutUint32(one[16:20], flags|0x00000008)
		for i := 48; i < 64; i++ {
			one[i] = 0
		}
		sig := st.computeSig(one)
		copy(one[48:64], sig)
		if next == 0 {
			break
		}
		offset += next
	}
}

func (st *smbConnState) computeSig(msg []byte) []byte {
	key := st.signingKey
	d := st.dialect
	if d == 0x0202 || d == 0x0210 {
		mac := hmac.New(sha256.New, key)
		mac.Write(msg)
		return mac.Sum(nil)[:16]
	}
	// SMB 3.x：AES-128-CMAC
	return aesCMAC(key, msg)
}

// aesCMAC RFC 4493 AES-CMAC，输出 16 字节。
func aesCMAC(key, msg []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return make([]byte, 16)
	}
	const bs = 16
	k1, k2 := cmacSubkeys(block)
	n := len(msg)
	var last [bs]byte
	complete := n > 0 && n%bs == 0
	blocks := n / bs
	if !complete {
		blocks++
	}
	if blocks == 0 {
		blocks = 1
	}
	x := make([]byte, bs)
	for i := 0; i < blocks-1; i++ {
		xorBlock(x, msg[i*bs:(i+1)*bs])
		block.Encrypt(x, x)
	}
	start := (blocks - 1) * bs
	if complete && n > 0 {
		copy(last[:], msg[start:start+bs])
		xorBlock(last[:], k1)
	} else {
		for i := 0; i < bs; i++ {
			last[i] = 0
		}
		rest := n - start
		copy(last[:], msg[start:n])
		last[rest] = 0x80
		xorBlock(last[:], k2)
	}
	xorBlock(x, last[:])
	block.Encrypt(x, x)
	out := make([]byte, bs)
	copy(out, x)
	return out
}

func cmacSubkeys(block cipher.Block) (k1, k2 []byte) {
	const bs = 16
	L := make([]byte, bs)
	block.Encrypt(L, L)
	k1 = make([]byte, bs)
	k2 = make([]byte, bs)
	cmacShift(k1, L)
	if L[0]&0x80 != 0 {
		k1[bs-1] ^= 0x87
	}
	cmacShift(k2, k1)
	if k1[0]&0x80 != 0 {
		k2[bs-1] ^= 0x87
	}
	return k1, k2
}

func cmacShift(dst, src []byte) {
	var overflow byte
	for i := len(src) - 1; i >= 0; i-- {
		dst[i] = src[i]<<1 | overflow
		overflow = src[i] >> 7
	}
}

func xorBlock(dst, src []byte) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}
