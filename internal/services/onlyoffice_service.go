package services

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"
)

type OnlyOfficeService struct {
	DB          *gorm.DB
	VersionsDir string
}

type OnlyOfficeEditorConfig struct {
	DocumentType string                 `json:"documentType"`
	Document     map[string]interface{} `json:"document"`
	EditorConfig map[string]interface{} `json:"editorConfig"`
	Token        string                 `json:"token,omitempty"`
}

var officeExts = map[string]string{
	".doc": "word", ".docx": "word", ".odt": "word", ".rtf": "word", ".txt": "word",
	".xls": "cell", ".xlsx": "cell", ".ods": "cell", ".csv": "cell",
	".ppt": "slide", ".pptx": "slide", ".odp": "slide",
	".pdf": "pdf",
}

func (s *OnlyOfficeService) IsEditable(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	_, ok := officeExts[ext]
	return ok
}

func (s *OnlyOfficeService) DocumentType(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	if t, ok := officeExts[ext]; ok {
		return t
	}
	return "word"
}

func (s *OnlyOfficeService) BuildEditorConfig(cfg settings.OnlyOffice, docURL, callbackURL, fileKey, title string, userID uint, username string) (*OnlyOfficeEditorConfig, error) {
	if !cfg.Enabled || cfg.ServerURL == "" {
		return nil, fmt.Errorf("ONLYOFFICE 未启用")
	}
	docType := s.DocumentType(title)
	payload := OnlyOfficeEditorConfig{
		DocumentType: docType,
		Document: map[string]interface{}{
			"fileType": strings.TrimPrefix(strings.ToLower(filepath.Ext(title)), "."),
			"key":      fileKey,
			"title":    title,
			"url":      docURL,
		},
		EditorConfig: map[string]interface{}{
			"callbackUrl": callbackURL,
			"lang":        "zh-CN",
			"mode":        "edit",
			"user": map[string]interface{}{
				"id":   fmt.Sprintf("%d", userID),
				"name": username,
			},
			"customization": map[string]interface{}{
				"autosave":  true,
				"forcesave": true,
			},
			"coEditing": map[string]interface{}{
				"mode":   "fast",
				"change": true,
			},
		},
	}
	payload.Document["permissions"] = map[string]interface{}{
		"edit":     true,
		"download": true,
		"print":    true,
		"review":   true,
	}
	if cfg.JWTSecret != "" {
		token, err := signOnlyOfficeJWT(cfg.JWTSecret, payload)
		if err != nil {
			return nil, err
		}
		payload.Token = token
	}
	return &payload, nil
}

func signOnlyOfficeJWT(secret string, payload OnlyOfficeEditorConfig) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	var claims jwt.MapClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(secret))
}

func (s *OnlyOfficeService) VerifyCallbackJWT(cfg settings.OnlyOffice, token string) error {
	if cfg.JWTSecret == "" || token == "" {
		return nil
	}
	_, err := jwt.Parse(token, func(t *jwt.Token) (interface{}, error) {
		return []byte(cfg.JWTSecret), nil
	})
	return err
}

// ParseCallbackPayload 解析 Document Server 回调：明文 JSON 或 JWT 包装的 token 字段。
func (s *OnlyOfficeService) ParseCallbackPayload(cfg settings.OnlyOffice, body []byte, authHeader string) (status int, fileURL string, err error) {
	var raw struct {
		Status int    `json:"status"`
		URL    string `json:"url"`
		Token  string `json:"token"`
	}
	_ = json.Unmarshal(body, &raw)
	token := strings.TrimSpace(raw.Token)
	if token == "" && strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		token = strings.TrimSpace(authHeader[7:])
	}
	if token != "" && cfg.JWTSecret != "" {
		parsed, perr := jwt.Parse(token, func(t *jwt.Token) (interface{}, error) {
			if t.Method != jwt.SigningMethodHS256 {
				return nil, fmt.Errorf("unexpected signing method")
			}
			return []byte(cfg.JWTSecret), nil
		})
		if perr != nil || !parsed.Valid {
			return 0, "", fmt.Errorf("invalid callback jwt")
		}
		claims, ok := parsed.Claims.(jwt.MapClaims)
		if !ok {
			return 0, "", fmt.Errorf("invalid callback claims")
		}
		// JWT 可能直接是 payload，或嵌套在 payload 字段中
		if nested, ok := claims["payload"].(map[string]interface{}); ok {
			claims = jwt.MapClaims(nested)
		}
		status = claimInt(claims["status"])
		fileURL = claimString(claims["url"])
		return status, fileURL, nil
	}
	return raw.Status, raw.URL, nil
}

func claimInt(v interface{}) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}

func claimString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (s *OnlyOfficeService) SaveRevision(storageID uint, path, sourcePath string, size int64, userID uint, keep int) error {
	if keep <= 0 {
		keep = 5
	}
	if s.VersionsDir == "" {
		s.VersionsDir = "./data/versions"
	}
	var maxVer int
	s.DB.Model(&models.FileRevision{}).Where("storage_id = ? AND path = ?", storageID, path).Select("COALESCE(MAX(version), 0)").Scan(&maxVer)
	ver := maxVer + 1
	relDir := filepath.Join(fmt.Sprintf("%d", storageID), hashPath(path))
	absDir := filepath.Join(s.VersionsDir, relDir)
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return err
	}
	backupName := fmt.Sprintf("v%d%s", ver, filepath.Ext(path))
	backupPath := filepath.Join(absDir, backupName)
	if err := copyFile(sourcePath, backupPath); err != nil {
		return err
	}
	relBackup := filepath.Join(relDir, backupName)
	if err := s.DB.Create(&models.FileRevision{
		StorageID:  storageID,
		Path:       path,
		Version:    ver,
		BackupPath: relBackup,
		Size:       size,
		CreatedBy:  userID,
	}).Error; err != nil {
		return err
	}
	var rows []models.FileRevision
	s.DB.Where("storage_id = ? AND path = ?", storageID, path).Order("version DESC").Find(&rows)
	if len(rows) > keep {
		for _, old := range rows[keep:] {
			_ = os.Remove(filepath.Join(s.VersionsDir, old.BackupPath))
			s.DB.Delete(&old)
		}
	}
	return nil
}

func (s *OnlyOfficeService) ListRevisions(storageID uint, path string) ([]models.FileRevision, error) {
	var rows []models.FileRevision
	err := s.DB.Where("storage_id = ? AND path = ?", storageID, path).Order("version DESC").Find(&rows).Error
	return rows, err
}

func (s *OnlyOfficeService) GetRevision(storageID uint, path string, version int) (*models.FileRevision, error) {
	var row models.FileRevision
	err := s.DB.Where("storage_id = ? AND path = ? AND version = ?", storageID, path, version).First(&row).Error
	if err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *OnlyOfficeService) RevisionAbsPath(row *models.FileRevision) string {
	if s.VersionsDir == "" {
		s.VersionsDir = "./data/versions"
	}
	return filepath.Join(s.VersionsDir, row.BackupPath)
}

func (s *OnlyOfficeService) ReadRevisionBytes(row *models.FileRevision) ([]byte, error) {
	return os.ReadFile(s.RevisionAbsPath(row))
}

func hashPath(p string) string {
	h := sha256.Sum256([]byte(p))
	return fmt.Sprintf("%x", h[:8])
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = out.ReadFrom(in)
	return err
}

func OnlyOfficeFileKey(storageID uint, path string, modTime time.Time) string {
	base := fmt.Sprintf("%d:%s:%d", storageID, path, modTime.Unix())
	h := hmac.New(sha256.New, []byte("onlyoffice-key"))
	h.Write([]byte(base))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))[:20]
}

func SortRevisionsDesc(rows []models.FileRevision) {
	sort.Slice(rows, func(i, j int) bool { return rows[i].Version > rows[j].Version })
}
