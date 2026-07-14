package security

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// NTHash 计算 NTLM NT Hash：MD4(UTF-16LE(password))，返回小写 hex（32 字符）。
func NTHash(password string) string {
	u := utf16.Encode([]rune(password))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	h := md4.New()
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// HashPasswordPair 同时生成 bcrypt 与 NTLM hash（SMB 网关鉴权需要）。
func HashPasswordPair(password string) (bcryptHash, ntlmHex string, err error) {
	bcryptHash, err = HashPassword(password)
	if err != nil {
		return "", "", err
	}
	return bcryptHash, NTHash(password), nil
}

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

// NTOWFv2 = HMAC_MD5(NTHash, UTF16(Upper(User) + Domain))
func ntowfv2(ntHash []byte, user, domain string) []byte {
	key := append(utf16LE(strings.ToUpper(user)), utf16LE(domain)...)
	mac := hmac.New(md5.New, ntHash)
	mac.Write(key)
	return mac.Sum(nil)
}

// VerifyNTLMv2 校验 Type3 的 NtChallengeResponse，成功返回 16 字节 SessionBaseKey。
func VerifyNTLMv2(ntHashHex, user, domain string, serverChallenge, ntResponse []byte) (sessionKey []byte, ok bool) {
	if len(serverChallenge) != 8 || len(ntResponse) < 16 {
		return nil, false
	}
	ntHash, err := hex.DecodeString(strings.TrimSpace(ntHashHex))
	if err != nil || len(ntHash) != 16 {
		return nil, false
	}
	responseKey := ntowfv2(ntHash, user, domain)
	ntProof := ntResponse[:16]
	temp := ntResponse[16:]
	mac := hmac.New(md5.New, responseKey)
	mac.Write(serverChallenge)
	mac.Write(temp)
	if !hmac.Equal(mac.Sum(nil), ntProof) {
		return nil, false
	}
	smac := hmac.New(md5.New, responseKey)
	smac.Write(ntProof)
	return smac.Sum(nil), true
}
