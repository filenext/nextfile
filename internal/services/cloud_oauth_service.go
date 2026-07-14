package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/settings"
	storagedrv "github.com/filenext/nextfile/internal/storage"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"gorm.io/gorm"
)

type CloudOAuthService struct {
	DB *gorm.DB
}

type cloudOAuthState struct {
	StorageID uint   `json:"storage_id"`
	Platform  string `json:"platform"`
	Nonce     string `json:"nonce"`
	Exp       int64  `json:"exp"`
}

var cloudDriverPlatforms = map[string]string{
	"onedrive":     "microsoft",
	"google_drive": "google",
	"baidu_pan":    "baidu",
}

func CloudPlatformForDriver(driver string) (string, bool) {
	p, ok := cloudDriverPlatforms[driver]
	return p, ok
}

func IsCloudStorageDriver(driver string) bool {
	_, ok := cloudDriverPlatforms[driver]
	return ok
}

func (s *CloudOAuthService) FindApp(cfg settings.CloudStorage, platform string) (*settings.CloudStorageApp, error) {
	for i := range cfg.Apps {
		a := &cfg.Apps[i]
		if a.Platform == platform {
			return a, nil
		}
	}
	return nil, fmt.Errorf("未配置云盘应用: %s", platform)
}

func (s *CloudOAuthService) oauthConfig(app *settings.CloudStorageApp, redirectURI string) *oauth2.Config {
	authURL, tokenURL := app.AuthURL, app.TokenURL
	scopes := splitOAuthScopes(app.Scopes)
	switch app.Platform {
	case "microsoft":
		authURL = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
		tokenURL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
		if len(scopes) == 0 {
			scopes = []string{"offline_access", "Files.ReadWrite.All", "User.Read"}
		}
	case "google":
		authURL = google.Endpoint.AuthURL
		tokenURL = google.Endpoint.TokenURL
		if len(scopes) == 0 {
			scopes = []string{"https://www.googleapis.com/auth/drive.file", "offline_access"}
		}
	case "baidu":
		authURL = "https://openapi.baidu.com/oauth/2.0/authorize"
		tokenURL = "https://openapi.baidu.com/oauth/2.0/token"
		if len(scopes) == 0 {
			scopes = []string{"basic", "netdisk"}
		}
		scopes = filterBaiduOAuthScopes(scopes)
	}
	return &oauth2.Config{
		ClientID:     app.ClientID,
		ClientSecret: app.ClientSecret,
		RedirectURL:  redirectURI,
		Scopes:       scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:  authURL,
			TokenURL: tokenURL,
		},
	}
}

func CloudOAuthRedirectURI(baseURL, platform string) string {
	baseURL = strings.TrimRight(baseURL, "/")
	return baseURL + "/api/storages/cloud-oauth/" + url.PathEscape(platform) + "/callback"
}

func (s *CloudOAuthService) BuildAuthURL(storageID uint, platform, redirectURI, secret string) (string, error) {
	cfg := settings.LoadCloudStorage(s.DB)
	if !cfg.Enabled {
		return "", fmt.Errorf("云盘对接未启用，请先在系统配置中开启")
	}
	app, err := s.FindApp(cfg, platform)
	if err != nil {
		return "", err
	}
	if !app.Enabled || app.ClientID == "" || app.ClientSecret == "" {
		return "", fmt.Errorf("请先在「云盘对接」中启用并填写 %s 的应用凭证", app.Name)
	}
	state, err := s.newState(storageID, platform, secret)
	if err != nil {
		return "", err
	}
	ocfg := s.oauthConfig(app, redirectURI)
	var opts []oauth2.AuthCodeOption
	switch platform {
	case "baidu":
		opts = append(opts,
			oauth2.SetAuthURLParam("confirm_login", "1"),
			oauth2.SetAuthURLParam("display", "page"),
		)
	default:
		opts = append(opts, oauth2.AccessTypeOffline, oauth2.ApprovalForce)
	}
	return ocfg.AuthCodeURL(state, opts...), nil
}

// filterBaiduOAuthScopes 移除百度当前应用未开放的 scope（如 share）。
func filterBaiduOAuthScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return []string{"basic", "netdisk"}
	}
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s == "share" {
			continue
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return []string{"basic", "netdisk"}
	}
	return out
}

func (s *CloudOAuthService) newState(storageID uint, platform, secret string) (string, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	st := cloudOAuthState{
		StorageID: storageID,
		Platform:  platform,
		Nonce:     hex.EncodeToString(nonce),
		Exp:       time.Now().Add(15 * time.Minute).Unix(),
	}
	raw, _ := json.Marshal(st)
	return security.SignState(string(raw), secret)
}

func (s *CloudOAuthService) ParseState(state, secret string) (*cloudOAuthState, error) {
	raw, err := security.VerifyState(state, secret)
	if err != nil {
		return nil, err
	}
	var st cloudOAuthState
	if json.Unmarshal([]byte(raw), &st) != nil {
		return nil, fmt.Errorf("invalid state")
	}
	if time.Now().Unix() > st.Exp {
		return nil, fmt.Errorf("state expired")
	}
	return &st, nil
}

func (s *CloudOAuthService) ExchangeAndSave(storageID uint, platform, redirectURI, code string) error {
	cfg := settings.LoadCloudStorage(s.DB)
	app, err := s.FindApp(cfg, platform)
	if err != nil {
		return err
	}
	ocfg := s.oauthConfig(app, redirectURI)
	token, err := ocfg.Exchange(context.Background(), code)
	if err != nil {
		return err
	}
	var st models.Storage
	if err := s.DB.First(&st, storageID).Error; err != nil {
		return fmt.Errorf("存储源不存在")
	}
	expectedPlatform, ok := CloudPlatformForDriver(st.Driver)
	if !ok || expectedPlatform != platform {
		return fmt.Errorf("存储驱动与云盘平台不匹配")
	}
	config := map[string]interface{}{}
	if st.Config != "" {
		_ = json.Unmarshal([]byte(st.Config), &config)
	}
	config["platform"] = platform
	config["connected"] = true
	config["access_token"] = token.AccessToken
	if token.RefreshToken != "" {
		config["refresh_token"] = token.RefreshToken
	}
	if !token.Expiry.IsZero() {
		config["token_expiry"] = token.Expiry.UTC().Format(time.RFC3339)
	}
	if platform == "baidu" && token.RefreshToken != "" {
		if access, refresh, scope, err := storagedrv.RefreshBaiduOAuthToken(token.RefreshToken, app.ClientID, app.ClientSecret); err == nil {
			if access != "" {
				config["access_token"] = access
			}
			if refresh != "" {
				config["refresh_token"] = refresh
			}
			if scope != "" {
				config["oauth_scope"] = scope
			}
		}
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	st.Config = string(raw)
	return s.DB.Save(&st).Error
}

func CloudStorageConfigSummary(raw string) map[string]interface{} {
	out := map[string]interface{}{}
	if raw == "" {
		return out
	}
	var cfg map[string]interface{}
	if json.Unmarshal([]byte(raw), &cfg) != nil {
		return out
	}
	for _, k := range []string{"platform", "remote_path", "connected", "account_name", "token_expiry", "oauth_scope"} {
		if v, ok := cfg[k]; ok {
			out[k] = v
		}
	}
	if _, ok := out["connected"]; !ok {
		out["connected"] = cfg["access_token"] != nil && cfg["access_token"] != ""
	}
	return out
}

func MergeCloudStorageConfig(driver string, raw map[string]interface{}, existing string) (string, error) {
	cfg := map[string]interface{}{}
	if existing != "" {
		_ = json.Unmarshal([]byte(existing), &cfg)
	}
	for k, v := range raw {
		if k == "access_token" || k == "refresh_token" {
			continue
		}
		cfg[k] = v
	}
	if platform, ok := CloudPlatformForDriver(driver); ok {
		cfg["platform"] = platform
	}
	if remote, ok := raw["remote_path"].(string); ok {
		cfg["remote_path"] = strings.TrimSpace(remote)
	}
	b, err := json.Marshal(cfg)
	return string(b), err
}

func StorageIDFromParam(id string) (uint, error) {
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		return 0, err
	}
	return uint(n), nil
}
