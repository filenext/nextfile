package settings

import (
	"encoding/json"
	"errors"

	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

const category = "settings"

func LoadSection[T any](db *gorm.DB, code string, defaults T) T {
	var row models.SysConfig
	err := db.Where("category = ? AND code = ? AND status = ?", category, code, "active").First(&row).Error
	if err != nil {
		return defaults
	}
	var out T
	if json.Unmarshal([]byte(row.Value), &out) != nil {
		return defaults
	}
	return out
}

func SaveSection(db *gorm.DB, code string, data any, updatedBy *uint) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var row models.SysConfig
	err = db.Where("category = ? AND code = ?", category, code).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		row = models.SysConfig{
			Category:  category,
			Code:      code,
			Value:     string(raw),
			Status:    "active",
			UpdatedBy: updatedBy,
		}
		return db.Create(&row).Error
	}
	if err != nil {
		return err
	}
	row.Value = string(raw)
	row.UpdatedBy = updatedBy
	row.Status = "active"
	return db.Save(&row).Error
}

func LoadGeneral(db *gorm.DB) General { return LoadSection(db, "general", DefaultGeneral()) }
func LoadOAuth(db *gorm.DB) OAuth {
	cfg := LoadSection(db, "oauth", DefaultOAuth())
	return MergeOAuthDefaults(cfg)
}
func LoadCloudStorage(db *gorm.DB) CloudStorage {
	cfg := LoadSection(db, "cloud_storage", DefaultCloudStorage())
	return MergeCloudStorageDefaults(cfg)
}
func LoadSecurity(db *gorm.DB) Security   { return MergeSecurityDefaults(LoadSection(db, "security", DefaultSecurity())) }
func LoadAccess(db *gorm.DB) Access       { return LoadSection(db, "access", DefaultAccess()) }
func LoadEmail(db *gorm.DB) Email         { return LoadSection(db, "email", DefaultEmail()) }
func LoadLDAP(db *gorm.DB) LDAP           { return LoadSection(db, "ldap", DefaultLDAP()) }
func LoadOnlyOffice(db *gorm.DB) OnlyOffice { return LoadSection(db, "onlyoffice", DefaultOnlyOffice()) }
func LoadGateway(db *gorm.DB) Gateway {
	return MergeGatewayDefaults(LoadSection(db, "gateway", DefaultGateway()))
}

func Seed(db *gorm.DB) error {
	sections := []struct {
		code string
		data any
	}{
		{"general", DefaultGeneral()},
		{"oauth", DefaultOAuth()},
		{"cloud_storage", DefaultCloudStorage()},
		{"security", DefaultSecurity()},
		{"access", DefaultAccess()},
		{"email", DefaultEmail()},
		{"ldap", DefaultLDAP()},
		{"onlyoffice", DefaultOnlyOffice()},
		{"gateway", DefaultGateway()},
	}
	for _, s := range sections {
		var count int64
		if err := db.Model(&models.SysConfig{}).Where("category = ? AND code = ?", category, s.code).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		if err := SaveSection(db, s.code, s.data, nil); err != nil {
			return err
		}
	}
	return nil
}
