package database

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func isPostgresDSN(dsn string) bool {
	lower := strings.ToLower(dsn)
	return strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://")
}

func Open(cfg *config.Config) (*gorm.DB, error) {
	dsn := cfg.DatabaseURL
	var dialector gorm.Dialector
	if isPostgresDSN(dsn) {
		dialector = postgres.Open(dsn)
	} else {
		if strings.HasPrefix(dsn, "file:") {
			dsn = strings.TrimPrefix(dsn, "file:")
		}
		dialector = sqlite.Open(dsn)
	}
	db, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Warn),
	})
	if err != nil {
		return nil, err
	}
	if err := db.AutoMigrate(
		&models.User{},
		&models.OAuthAccount{},
		&models.FileRevision{},
		&models.AuthRevokedToken{},
		&models.PasswordResetToken{},
		&models.SysConfig{},
		&models.SysLog{},
		&models.Storage{},
		&models.Agent{},
		&models.AgentDocument{},
		&models.DocumentChunk{},
		&models.AIDirectoryConfig{},
		&models.Department{},
		&models.AgentAccess{},
		&models.StorageMount{},
		&models.PathACLEntry{},
		&models.ShareLink{},
		&models.PickupCode{},
		&models.Plugin{},
		&models.StorageSync{},
		&models.UploadSession{},
		&models.PersonalAccessToken{},
	); err != nil {
		return nil, err
	}
	if !db.Migrator().HasColumn(&models.PickupCode{}, "ShareToken") {
		if err := db.Migrator().AddColumn(&models.PickupCode{}, "ShareToken"); err != nil {
			return nil, err
		}
		log.Printf("migrated pickup_codes.share_token column")
	}
	if err := migrateWebLoginEnabled(db); err != nil {
		return nil, err
	}
	if err := seedAdmin(db, cfg); err != nil {
		return nil, err
	}
	if err := seedSuperAdmin(db, cfg); err != nil {
		return nil, err
	}
	if err := seedGuest(db, cfg); err != nil {
		return nil, err
	}
	if err := backfillNTLMHashes(db, cfg); err != nil {
		return nil, err
	}
	if err := seedStorage(db, cfg); err != nil {
		return nil, err
	}
	if err := seedBranding(db); err != nil {
		return nil, err
	}
	if err := seedSystemConfig(db); err != nil {
		return nil, err
	}
	if err := seedAuthConfig(db); err != nil {
		return nil, err
	}
	if err := settings.Seed(db); err != nil {
		return nil, err
	}
	if err := seedPlugins(db); err != nil {
		return nil, err
	}
	return db, nil
}

func seedPlugins(db *gorm.DB) error {
	var count int64
	if err := db.Model(&models.Plugin{}).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	item := models.Plugin{
		PluginID:   "qa-mock",
		Name:       "智能问答 Mock",
		Type:       "ai",
		BaseURL:    "http://localhost:9443",
		WebhookURL: "",
		Hooks:      `["file.upload","file.delete"]`,
		Enabled:    0,
		Config:     `{}`,
	}
	if err := db.Create(&item).Error; err != nil {
		return err
	}
	log.Printf("seed plugin: %s", item.Name)
	return nil
}

func seedAdmin(db *gorm.DB, cfg *config.Config) error {
	var count int64
	if err := db.Model(&models.User{}).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	hash, ntlm, err := security.HashPasswordPair(cfg.DefaultAdminPassword)
	if err != nil {
		return err
	}
	admin := models.User{
		Username:        cfg.DefaultAdminUser,
		PasswordHash:    hash,
		NTLMHash:        ntlm,
		Role:            models.RoleAdmin,
		Timezone:        "UTC",
		WebLoginEnabled: 1,
	}
	if err := db.Create(&admin).Error; err != nil {
		return err
	}
	log.Printf("seed admin user: %s", cfg.DefaultAdminUser)
	return nil
}

func seedSuperAdmin(db *gorm.DB, cfg *config.Config) error {
	username := strings.TrimSpace(cfg.DefaultSuperAdminUser)
	if username == "" {
		username = "superadmin"
	}
	var existing models.User
	err := db.Where("username = ?", username).First(&existing).Error
	if err == nil {
		if existing.Role != models.RoleSuperAdmin {
			return db.Model(&existing).Update("role", models.RoleSuperAdmin).Error
		}
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	pass := strings.TrimSpace(cfg.DefaultSuperAdminPassword)
	if pass == "" {
		pass = "superadmin2026"
	}
	hash, ntlm, err := security.HashPasswordPair(pass)
	if err != nil {
		return err
	}
	u := models.User{
		Username:        username,
		PasswordHash:    hash,
		NTLMHash:        ntlm,
		Role:            models.RoleSuperAdmin,
		Timezone:        "UTC",
		WebLoginEnabled: 1,
	}
	if err := db.Create(&u).Error; err != nil {
		return err
	}
	log.Printf("seed superadmin user: %s", username)
	return nil
}

// migrateWebLoginEnabled 为既有用户补齐 Web 登录开关（列首次出现时全部默认允许）。
func migrateWebLoginEnabled(db *gorm.DB) error {
	var flag models.SysConfig
	err := db.Where("category = ? AND code = ?", "migration", "web_login_enabled_v1").First(&flag).Error
	if err == nil {
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	if err := db.Model(&models.User{}).Where("username <> ?", "guest").Update("web_login_enabled", 1).Error; err != nil {
		return err
	}
	return db.Create(&models.SysConfig{
		Category: "migration",
		Code:     "web_login_enabled_v1",
		Value:    "1",
		Status:   "active",
	}).Error
}

func seedGuest(db *gorm.DB, cfg *config.Config) error {
	var existing models.User
	err := db.Where("username = ?", "guest").First(&existing).Error
	if err == nil {
		if existing.WebLoginEnabled != 0 {
			return db.Model(&existing).Update("web_login_enabled", 0).Error
		}
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	pass := strings.TrimSpace(os.Getenv("DEFAULT_GUEST_PASSWORD"))
	if pass == "" {
		pass = "guest"
	}
	hash, ntlm, err := security.HashPasswordPair(pass)
	if err != nil {
		return err
	}
	guest := models.User{
		Username:        "guest",
		PasswordHash:    hash,
		NTLMHash:        ntlm,
		Role:            models.RoleUser,
		Timezone:        "UTC",
		WebLoginEnabled: 0,
	}
	if err := db.Create(&guest).Error; err != nil {
		return err
	}
	log.Printf("seed guest user (web login disabled)")
	return nil
}

// backfillNTLMHashes 为缺少 ntlm_hash 的种子账号补齐（仅当当前密码仍是默认值时）。
func backfillNTLMHashes(db *gorm.DB, cfg *config.Config) error {
	type pair struct{ user, pass string }
	list := []pair{
		{cfg.DefaultAdminUser, cfg.DefaultAdminPassword},
	}
	su := strings.TrimSpace(cfg.DefaultSuperAdminUser)
	if su == "" {
		su = "superadmin"
	}
	sp := strings.TrimSpace(cfg.DefaultSuperAdminPassword)
	if sp == "" {
		sp = "superadmin2026"
	}
	list = append(list, pair{su, sp})
	gp := strings.TrimSpace(os.Getenv("DEFAULT_GUEST_PASSWORD"))
	if gp == "" {
		gp = "guest"
	}
	list = append(list, pair{"guest", gp})

	for _, p := range list {
		if strings.TrimSpace(p.user) == "" || p.pass == "" {
			continue
		}
		var u models.User
		if err := db.Where("username = ?", p.user).First(&u).Error; err != nil {
			continue
		}
		if u.NTLMHash != "" {
			continue
		}
		if !security.VerifyPassword(p.pass, u.PasswordHash) {
			continue
		}
		nt := security.NTHash(p.pass)
		if err := db.Model(&u).Update("ntlm_hash", nt).Error; err != nil {
			return err
		}
		log.Printf("backfilled NTLM hash for user %s", p.user)
	}
	return nil
}

func seedStorage(db *gorm.DB, cfg *config.Config) error {
	var count int64
	if err := db.Model(&models.Storage{}).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	basePath := cfg.StorageLocalRoot
	if !filepath.IsAbs(basePath) {
		abs, err := filepath.Abs(basePath)
		if err != nil {
			return err
		}
		basePath = abs
	}
	if err := os.MkdirAll(basePath, 0o755); err != nil {
		return err
	}
	raw, err := json.Marshal(map[string]string{"base_path": basePath})
	if err != nil {
		return err
	}
	item := models.Storage{
		Name:     "本地存储",
		Driver:   "local",
		RootPath: "/",
		Config:   string(raw),
		Enabled:  1,
		Remark:   "默认本地存储，路径可通过 STORAGE_LOCAL_ROOT 或管理后台配置",
	}
	if err := db.Create(&item).Error; err != nil {
		return err
	}
	log.Printf("seed storage: %s -> %s", item.Name, basePath)
	return nil
}

func seedBranding(db *gorm.DB) error {
	defaults := map[string]string{
		"site_name":              "NextFile",
		"tagline":                "统一文件管理 · 智能体",
		"primary_color":          "#2563eb",
		"logo_url":               "",
		"favicon_url":            "",
		"logo_text":              "",
		"login_description":      "安全、简洁的多存储源文件管理，内置 AI 对话与智能体扩展。支持本地与多云接入，并可经开放协议对外访问。",
		"footer_powered_by_name": "NextFile",
		"footer_icp":             "",
	}
	for code, value := range defaults {
		var count int64
		if err := db.Model(&models.SysConfig{}).Where("category = ? AND code = ?", "site", code).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		if err := db.Create(&models.SysConfig{
			Category: "site",
			Code:     code,
			Value:    value,
			Status:   "active",
		}).Error; err != nil {
			return err
		}
	}
	return nil
}

func seedSystemConfig(db *gorm.DB) error {
	defaults := map[string]string{
		"page_size": "20",
	}
	for code, value := range defaults {
		var count int64
		if err := db.Model(&models.SysConfig{}).Where("category = ? AND code = ?", "system", code).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		if err := db.Create(&models.SysConfig{
			Category: "system",
			Code:     code,
			Value:    value,
			Status:   "active",
		}).Error; err != nil {
			return err
		}
	}
	return nil
}

func seedAuthConfig(db *gorm.DB) error {
	defaults := map[string]string{
		"allow_register": "1",
	}
	for code, value := range defaults {
		var count int64
		if err := db.Model(&models.SysConfig{}).Where("category = ? AND code = ?", "auth", code).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		if err := db.Create(&models.SysConfig{
			Category: "auth",
			Code:     code,
			Value:    value,
			Status:   "active",
		}).Error; err != nil {
			return err
		}
	}
	return nil
}
