package services

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/filenext/nextfile/internal/settings"
)

func ValidatePassword(pwd string, sec settings.Security) error {
	if len(pwd) < sec.PasswordMinLen {
		return fmt.Errorf("密码至少 %d 位", sec.PasswordMinLen)
	}
	if sec.PasswordRequireUpper && !hasRune(pwd, unicode.IsUpper) {
		return fmt.Errorf("密码需包含大写字母")
	}
	if sec.PasswordRequireLower && !hasRune(pwd, unicode.IsLower) {
		return fmt.Errorf("密码需包含小写字母")
	}
	if sec.PasswordRequireDigit && !hasRune(pwd, unicode.IsDigit) {
		return fmt.Errorf("密码需包含数字")
	}
	if sec.PasswordRequireSpecial && !hasSpecial(pwd) {
		return fmt.Errorf("密码需包含特殊字符")
	}
	return nil
}

func hasRune(s string, fn func(rune) bool) bool {
	for _, r := range s {
		if fn(r) {
			return true
		}
	}
	return false
}

func hasSpecial(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

func PasswordRulesText(sec settings.Security) []string {
	var rules []string
	rules = append(rules, fmt.Sprintf("至少 %d 位", sec.PasswordMinLen))
	if sec.PasswordRequireUpper {
		rules = append(rules, "包含大写字母")
	}
	if sec.PasswordRequireLower {
		rules = append(rules, "包含小写字母")
	}
	if sec.PasswordRequireDigit {
		rules = append(rules, "包含数字")
	}
	if sec.PasswordRequireSpecial {
		rules = append(rules, "包含特殊字符")
	}
	return rules
}

func MatchBlacklist(value string, patterns []string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(v, strings.ToLower(p)) {
			return true
		}
	}
	return false
}
