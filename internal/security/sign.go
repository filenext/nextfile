package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func SignFileURL(secret, storageID, path string, expireAt time.Time) string {
	exp := expireAt.Unix()
	payload := fmt.Sprintf("%s|%s|%d", storageID, path, exp)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyFileURL(secret, storageID, path, sign string, expUnix int64) bool {
	if sign == "" || expUnix <= 0 {
		return false
	}
	if time.Now().Unix() > expUnix {
		return false
	}
	expected := SignFileURL(secret, storageID, path, time.Unix(expUnix, 0))
	return hmac.Equal([]byte(strings.ToLower(sign)), []byte(strings.ToLower(expected)))
}

func ParseExp(exp string) (int64, error) {
	return strconv.ParseInt(exp, 10, 64)
}
