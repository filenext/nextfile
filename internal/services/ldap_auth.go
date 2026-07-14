package services

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/filenext/nextfile/internal/settings"
	ldap "github.com/go-ldap/ldap/v3"
)

type LDAPAuth struct{}

type LDAPUser struct {
	Username string
	Email    string
	DN       string
}

func (l *LDAPAuth) Authenticate(cfg settings.LDAP, username, password string) (*LDAPUser, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("LDAP 未启用")
	}
	if username == "" || password == "" {
		return nil, fmt.Errorf("用户名或密码为空")
	}
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	var conn *ldap.Conn
	var err error
	if cfg.UseTLS {
		conn, err = ldap.DialTLS("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12})
	} else {
		conn, err = ldap.DialURL("ldap://" + addr)
	}
	if err != nil {
		return nil, fmt.Errorf("连接 LDAP 失败: %w", err)
	}
	defer conn.Close()
	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, cfg.BindPass); err != nil {
			return nil, fmt.Errorf("LDAP 绑定失败: %w", err)
		}
	}
	filter := fmt.Sprintf(cfg.UserFilter, ldap.EscapeFilter(username))
	searchReq := ldap.NewSearchRequest(
		cfg.BaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false,
		filter,
		[]string{"dn", cfg.UsernameAttr, cfg.EmailAttr},
		nil,
	)
	res, err := conn.Search(searchReq)
	if err != nil || len(res.Entries) == 0 {
		return nil, fmt.Errorf("LDAP 用户不存在")
	}
	entry := res.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		return nil, fmt.Errorf("LDAP 认证失败")
	}
	uname := entry.GetAttributeValue(cfg.UsernameAttr)
	if uname == "" {
		uname = username
	}
	email := entry.GetAttributeValue(cfg.EmailAttr)
	return &LDAPUser{Username: uname, Email: email, DN: entry.DN}, nil
}

func (l *LDAPAuth) Test(cfg settings.LDAP) error {
	if cfg.Host == "" || cfg.BaseDN == "" {
		return fmt.Errorf("请填写 Host 与 Base DN")
	}
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	var conn *ldap.Conn
	var err error
	if cfg.UseTLS {
		conn, err = ldap.DialTLS("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12})
	} else {
		conn, err = ldap.DialURL("ldap://" + addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if cfg.BindDN != "" {
		return conn.Bind(cfg.BindDN, cfg.BindPass)
	}
	return nil
}

func LDAPUsernameFromDN(dn string) string {
	parts := strings.Split(dn, ",")
	if len(parts) == 0 {
		return dn
	}
	first := parts[0]
	if i := strings.Index(first, "="); i >= 0 {
		return first[i+1:]
	}
	return first
}
