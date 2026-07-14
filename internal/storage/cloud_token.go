package storage

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

type cloudTokenManager struct {
	storageID    uint
	db           *gorm.DB
	cfg          *CloudStorageConfig
	clientID     string
	clientSecret string
	tokenURL     string
	http         *http.Client
}

func newCloudTokenManager(storageID uint, db *gorm.DB, cfg CloudStorageConfig, clientID, clientSecret, tokenURL string) *cloudTokenManager {
	return &cloudTokenManager{
		storageID:    storageID,
		db:           db,
		cfg:          &cfg,
		clientID:     clientID,
		clientSecret: clientSecret,
		tokenURL:     tokenURL,
		http:         &http.Client{Timeout: 30 * time.Second},
	}
}

func (m *cloudTokenManager) accessToken() (string, error) {
	if err := m.ensureAccessToken(); err != nil {
		return "", err
	}
	return m.cfg.AccessToken, nil
}

func (m *cloudTokenManager) ensureAccessToken() error {
	if m.cfg.TokenExpiry != "" {
		if exp, err := time.Parse(time.RFC3339, m.cfg.TokenExpiry); err == nil {
			if time.Until(exp) > 5*time.Minute {
				return nil
			}
		}
	}
	if strings.TrimSpace(m.cfg.RefreshToken) == "" {
		return fmt.Errorf("access_token 已过期，请重新 OAuth 授权")
	}
	q := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {m.cfg.RefreshToken},
		"client_id":     {m.clientID},
		"client_secret": {m.clientSecret},
	}
	resp, err := m.http.PostForm(m.tokenURL, q)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var data struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	if json.Unmarshal(body, &data) != nil {
		return fmt.Errorf("刷新 token 失败")
	}
	if data.Error != "" {
		return fmt.Errorf("刷新 token 失败: %s", data.ErrorDesc)
	}
	if data.AccessToken == "" {
		return fmt.Errorf("刷新 token 失败: 空 access_token")
	}
	m.cfg.AccessToken = data.AccessToken
	if data.RefreshToken != "" {
		m.cfg.RefreshToken = data.RefreshToken
	}
	if data.ExpiresIn > 0 {
		m.cfg.TokenExpiry = time.Now().Add(time.Duration(data.ExpiresIn) * time.Second).UTC().Format(time.RFC3339)
	}
	m.cfg.Connected = true
	return m.persistTokens()
}

func (m *cloudTokenManager) persistTokens() error {
	var storage models.Storage
	if err := m.db.First(&storage, m.storageID).Error; err != nil {
		return err
	}
	cfg := map[string]interface{}{}
	if storage.Config != "" {
		_ = json.Unmarshal([]byte(storage.Config), &cfg)
	}
	cfg["access_token"] = m.cfg.AccessToken
	cfg["refresh_token"] = m.cfg.RefreshToken
	cfg["token_expiry"] = m.cfg.TokenExpiry
	cfg["connected"] = true
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return m.db.Model(&storage).Update("config", string(raw)).Error
}
