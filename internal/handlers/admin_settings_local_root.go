package handlers

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/settings"
)

func (h *AdminSettingsHandler) primaryLocalStorage() (*models.Storage, error) {
	var st models.Storage
	err := h.DB.Where("driver = ? OR driver = ?", "local", "").Order("id ASC").First(&st).Error
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (h *AdminSettingsHandler) primaryLocalBasePath() string {
	st, err := h.primaryLocalStorage()
	if err != nil {
		return ""
	}
	var cfg struct {
		BasePath string `json:"base_path"`
	}
	_ = json.Unmarshal([]byte(st.Config), &cfg)
	return strings.TrimSpace(cfg.BasePath)
}

func (h *AdminSettingsHandler) fallbackStorageLocalRoot() string {
	if h.Cfg == nil || h.Cfg.StorageLocalRoot == "" {
		return ""
	}
	abs, err := filepath.Abs(h.Cfg.StorageLocalRoot)
	if err != nil {
		return h.Cfg.StorageLocalRoot
	}
	return abs
}

func (h *AdminSettingsHandler) enrichGeneral(g settings.General) settings.General {
	if strings.TrimSpace(g.LocalFilesRoot) != "" {
		return g
	}
	root := h.primaryLocalBasePath()
	if root == "" {
		root = h.fallbackStorageLocalRoot()
	} else if !filepath.IsAbs(root) {
		if abs, err := filepath.Abs(root); err == nil {
			root = abs
		}
	}
	g.LocalFilesRoot = root
	return g
}

func normalizeLocalFilesRoot(raw string) (string, error) {
	root := strings.TrimSpace(raw)
	if root == "" {
		return "", os.ErrInvalid
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return "", err
	}
	return abs, nil
}

func (h *AdminSettingsHandler) syncPrimaryLocalBasePath(absRoot string) error {
	st, err := h.primaryLocalStorage()
	if err != nil {
		return err
	}
	var raw string
	if h.Manager != nil {
		raw, err = h.Manager.EncodeLocalConfig(absRoot)
		if err != nil {
			return err
		}
	} else {
		b, err := json.Marshal(map[string]string{"base_path": absRoot})
		if err != nil {
			return err
		}
		raw = string(b)
	}
	return h.DB.Model(st).Update("config", raw).Error
}
