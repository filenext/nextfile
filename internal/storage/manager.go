package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/settings"
	"gorm.io/gorm"
)

var supportedDrivers = map[string]bool{
	"local":  true,
	"s3":     true,
	"ftp":    true,
	"sftp":   true,
	"webdav": true,
	"nfs":    true,
	"smb":    true,
	"onedrive":     true,
	"google_drive": true,
	"baidu_pan":    true,
}

func IsSupportedDriver(driver string) bool {
	if driver == "" {
		return true
	}
	return supportedDrivers[driver]
}

type Manager struct {
	DB  *gorm.DB
	Cfg *config.Config
}

func (m *Manager) cloudApp(platform string) (*settings.CloudStorageApp, error) {
	cloudCfg := settings.LoadCloudStorage(m.DB)
	for i := range cloudCfg.Apps {
		if cloudCfg.Apps[i].Platform == platform {
			return &cloudCfg.Apps[i], nil
		}
	}
	return nil, fmt.Errorf("未配置云盘应用: %s", platform)
}

func (m *Manager) newBaiduPanDriver(s *models.Storage) (Driver, error) {
	cfg := parseConfig[CloudStorageConfig](s.Config)
	app, err := m.cloudApp("baidu")
	if err != nil {
		return nil, err
	}
	return NewBaiduPanDriver(BaiduPanOptions{
		StorageID:    s.ID,
		DB:           m.DB,
		Config:       cfg,
		ClientID:     app.ClientID,
		ClientSecret: app.ClientSecret,
	})
}

func (m *Manager) GetStorage(id uint) (*models.Storage, error) {
	var s models.Storage
	if err := m.DB.First(&s, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &s, nil
}

func (m *Manager) DriverFor(s *models.Storage) (Driver, error) {
	switch s.Driver {
	case "local", "":
		basePath, err := m.localBasePath(s)
		if err != nil {
			return nil, err
		}
		return NewLocalDriver(basePath)
	case "s3":
		cfg := parseConfig[S3Config](s.Config)
		return NewS3Driver(cfg)
	case "ftp":
		cfg := parseConfig[FTPConfig](s.Config)
		return NewFTPDriver(cfg)
	case "sftp":
		cfg := parseConfig[FTPConfig](s.Config)
		if cfg.Port == 0 {
			cfg.Port = 22
		}
		return NewSFTPDriver(cfg)
	case "webdav":
		cfg := parseConfig[WebDAVConfig](s.Config)
		return NewWebDAVDriver(cfg)
	case "nfs":
		cfg := parseConfig[NFSConfig](s.Config)
		return NewNFSDriver(cfg)
	case "smb":
		cfg := parseConfig[SMBConfig](s.Config)
		return NewSMBDriver(cfg)
	case "baidu_pan":
		return m.newBaiduPanDriver(s)
	case "onedrive":
		return m.newOneDriveDriver(s)
	case "google_drive":
		return m.newGoogleDriveDriver(s)
	default:
		return nil, ErrUnsupported
	}
}

func (m *Manager) LocalBasePath(s *models.Storage) (string, error) {
	return m.localBasePath(s)
}

func (m *Manager) localBasePath(s *models.Storage) (string, error) {
	cfg := parseConfig[LocalConfig](s.Config)
	base := cfg.BasePath
	if base == "" {
		base = m.Cfg.StorageLocalRoot
	}
	if !filepath.IsAbs(base) {
		abs, err := filepath.Abs(base)
		if err != nil {
			return "", err
		}
		base = abs
	}
	return base, nil
}

func (m *Manager) EncodeLocalConfig(basePath string) (string, error) {
	if basePath == "" {
		basePath = m.Cfg.StorageLocalRoot
	}
	if !filepath.IsAbs(basePath) {
		abs, err := filepath.Abs(basePath)
		if err != nil {
			return "", err
		}
		basePath = abs
	}
	return encodeConfig(LocalConfig{BasePath: basePath})
}

func (m *Manager) EncodeDriverConfig(driver string, raw map[string]interface{}) (string, error) {
	switch driver {
	case "local", "":
		basePath := ""
		if raw != nil {
			if v, ok := raw["base_path"].(string); ok {
				basePath = v
			}
		}
		return m.EncodeLocalConfig(basePath)
	case "s3":
		cfg := S3Config{}
		if raw != nil {
			b, _ := json.Marshal(raw)
			_ = json.Unmarshal(b, &cfg)
		}
		return encodeConfig(cfg)
	case "ftp":
		cfg := FTPConfig{Port: 21}
		if raw != nil {
			b, _ := json.Marshal(raw)
			_ = json.Unmarshal(b, &cfg)
		}
		if cfg.Port == 0 {
			cfg.Port = 21
		}
		return encodeConfig(cfg)
	case "sftp":
		cfg := FTPConfig{Port: 22}
		if raw != nil {
			b, _ := json.Marshal(raw)
			_ = json.Unmarshal(b, &cfg)
		}
		if cfg.Port == 0 {
			cfg.Port = 22
		}
		return encodeConfig(cfg)
	case "webdav":
		cfg := WebDAVConfig{}
		if raw != nil {
			b, _ := json.Marshal(raw)
			_ = json.Unmarshal(b, &cfg)
		}
		return encodeConfig(cfg)
	case "nfs":
		cfg := NFSConfig{Version: 4}
		if raw != nil {
			b, _ := json.Marshal(raw)
			_ = json.Unmarshal(b, &cfg)
		}
		cfg = normalizeNFSConfig(cfg)
		if err := cfg.validate(); err != nil {
			return "", err
		}
		return encodeConfig(cfg)
	case "smb":
		cfg := SMBConfig{Port: 445}
		if raw != nil {
			b, _ := json.Marshal(raw)
			_ = json.Unmarshal(b, &cfg)
		}
		cfg = normalizeSMBConfig(cfg)
		if err := cfg.validate(); err != nil {
			return "", err
		}
		return encodeConfig(cfg)
	case "onedrive", "google_drive", "baidu_pan":
		if raw == nil {
			raw = map[string]interface{}{}
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return "", err
		}
		cfg := map[string]interface{}{}
		if json.Unmarshal(b, &cfg) != nil {
			return "", errors.New("云盘配置无效")
		}
		if driver == "onedrive" {
			cfg["platform"] = "microsoft"
		} else if driver == "google_drive" {
			cfg["platform"] = "google"
		} else {
			cfg["platform"] = "baidu"
		}
		b, err = json.Marshal(cfg)
		return string(b), err
	default:
		return "", ErrUnsupported
	}
}

func (m *Manager) ParseLocalConfig(raw string) LocalConfig {
	return parseConfig[LocalConfig](raw)
}

func (m *Manager) ParseDriverConfig(driver, raw string) map[string]interface{} {
	out := map[string]interface{}{}
	switch driver {
	case "local", "":
		cfg := parseConfig[LocalConfig](raw)
		out["base_path"] = cfg.BasePath
	case "s3":
		cfg := parseConfig[S3Config](raw)
		out["endpoint"] = cfg.Endpoint
		out["bucket"] = cfg.Bucket
		out["access_key"] = cfg.AccessKey
		out["secret_key"] = cfg.SecretKey
		out["region"] = cfg.Region
		out["use_ssl"] = cfg.UseSSL
		out["prefix"] = cfg.Prefix
	case "ftp", "sftp":
		cfg := parseConfig[FTPConfig](raw)
		out["host"] = cfg.Host
		out["port"] = cfg.Port
		out["username"] = cfg.Username
		out["password"] = cfg.Password
		out["base_path"] = cfg.BasePath
	case "webdav":
		cfg := parseConfig[WebDAVConfig](raw)
		out["url"] = cfg.URL
		out["username"] = cfg.Username
		out["password"] = cfg.Password
	case "nfs":
		cfg := parseConfig[NFSConfig](raw)
		out["server"] = cfg.Server
		out["export"] = cfg.Export
		out["mount_point"] = cfg.MountPoint
		out["sub_path"] = cfg.SubPath
		if cfg.Version == 0 {
			cfg.Version = 4
		}
		out["version"] = cfg.Version
		out["options"] = cfg.Options
	case "smb":
		cfg := parseConfig[SMBConfig](raw)
		out["host"] = cfg.Host
		if cfg.Port == 0 {
			cfg.Port = 445
		}
		out["port"] = cfg.Port
		out["username"] = cfg.Username
		out["password"] = cfg.Password
		out["domain"] = cfg.Domain
		out["share"] = cfg.Share
		out["base_path"] = cfg.BasePath
	case "onedrive", "google_drive", "baidu_pan":
		out = ParseCloudStorageConfig(raw)
	}
	return out
}

func FileItemOut(item FileItem) map[string]interface{} {
	out := map[string]interface{}{
		"name":     item.Name,
		"path":     item.Path,
		"size":     item.Size,
		"is_dir":   item.IsDir,
		"modified": FormatModified(item.Modified),
	}
	if item.MimeType != "" {
		out["mime_type"] = item.MimeType
	}
	return out
}
