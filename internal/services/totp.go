package services

import (
	"net/url"
	"strings"

	"github.com/filenext/nextfile/internal/security"
	"github.com/pquerna/otp/totp"
)

func GenerateTOTPSecret(issuer, account string) (secret string, otpURL string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: account,
		SecretSize:  20,
	})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

func VerifyTOTP(secret, code string) bool {
	secret = strings.TrimSpace(secret)
	code = strings.TrimSpace(code)
	if secret == "" || code == "" {
		return false
	}
	return totp.Validate(code, secret)
}

func CreateTempToken(secret, algorithm string, userID uint, username, role string, minutes int) (string, error) {
	token, _, err := security.CreatePurposeToken(secret, algorithm, minutes, userID, username, role, "totp")
	return token, err
}

func QRCodeURL(otpURL string) string {
	return "https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=" + url.QueryEscape(otpURL)
}
