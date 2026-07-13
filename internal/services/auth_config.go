package services

import (
	"gorm.io/gorm"
)

func ConfigBool(db *gorm.DB, category, code string, defaultVal bool) bool {
	var row struct{ Value string }
	err := db.Table("sys_configs").
		Select("value").
		Where("category = ? AND code = ? AND status = ?", category, code, "active").
		Limit(1).
		Scan(&row).Error
	if err != nil || row.Value == "" {
		return defaultVal
	}
	return row.Value == "1" || row.Value == "true" || row.Value == "yes"
}

func AllowRegister(db *gorm.DB) bool {
	return ConfigBool(db, "auth", "allow_register", true)
}
