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

	"github.com/ai-file/server/internal/models"
	"github.com/ai-file/server/internal/settings"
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
				"autosave": true,
			},
		},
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
