package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func SignFileAccess(storageID uint, path string, secret string, ttl time.Duration) string {
	exp := time.Now().Add(ttl).Unix()
	payload := fmt.Sprintf("%d|%s|%d", storageID, path, exp)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

func VerifyFileAccess(token, secret string) (storageID uint, path string, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return 0, "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return 0, "", false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payloadBytes)
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return 0, "", false
	}
	seg := strings.Split(string(payloadBytes), "|")
	if len(seg) != 3 {
		return 0, "", false
	}
	sid, _ := strconv.ParseUint(seg[0], 10, 64)
	exp, _ := strconv.ParseInt(seg[2], 10, 64)
	if time.Now().Unix() > exp {
		return 0, "", false
	}
	return uint(sid), seg[1], true
}
