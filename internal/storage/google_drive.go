package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

const googleDriveAPIBase = "https://www.googleapis.com/drive/v3"

type GoogleDriveDriver struct {
	tokens   *cloudTokenManager
	basePath string
	http     *http.Client
}

type GoogleDriveOptions struct {
	StorageID    uint
	DB           *gorm.DB
	Config       CloudStorageConfig
	ClientID     string
	ClientSecret string
}

func NewGoogleDriveDriver(opts GoogleDriveOptions) (*GoogleDriveDriver, error) {
	if strings.TrimSpace(opts.Config.AccessToken) == "" {
		return nil, fmt.Errorf("Google Drive 未授权，请先完成 OAuth 授权")
	}
	if strings.TrimSpace(opts.ClientID) == "" || strings.TrimSpace(opts.ClientSecret) == "" {
		return nil, fmt.Errorf("请先在「云盘对接」中配置 Google Drive Client ID / Secret")
	}
	basePath := NormalizeVirtual(opts.Config.RemotePath)
	if basePath == "" {
		basePath = "/"
	}
	cfg := opts.Config
	return &GoogleDriveDriver{
		tokens: newCloudTokenManager(
			opts.StorageID, opts.DB, cfg, opts.ClientID, opts.ClientSecret,
			"https://oauth2.googleapis.com/token",
		),
		basePath: basePath,
		http:     &http.Client{Timeout: 120 * time.Second},
	}, nil
}

func (d *GoogleDriveDriver) remotePath(virtualPath string) string {
	return cloudRemotePath(d.basePath, virtualPath)
}

func (d *GoogleDriveDriver) virtualPath(remotePath string) string {
	return cloudVirtualPath(d.basePath, remotePath)
}

type googleDriveFile struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	MimeType     string `json:"mimeType"`
	Size         string `json:"size"`
	ModifiedTime string `json:"modifiedTime"`
}

func (d *GoogleDriveDriver) apiRequest(method, apiURL string, body io.Reader, contentType string) ([]byte, error) {
	token, err := d.tokens.accessToken()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, apiURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("Google Drive API HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return raw, nil
}

func googleDriveFolderMime() string {
	return "application/vnd.google-apps.folder"
}

func (d *GoogleDriveDriver) resolveFolderID(remotePath string) (string, error) {
	remotePath = NormalizeVirtual(remotePath)
	if remotePath == "/" {
		return "root", nil
	}
	parts := strings.Split(strings.Trim(remotePath, "/"), "/")
	parentID := "root"
	for _, name := range parts {
		id, err := d.findChildFolder(parentID, name)
		if err != nil {
			return "", err
		}
		parentID = id
	}
	return parentID, nil
}

func (d *GoogleDriveDriver) findChildFolder(parentID, name string) (string, error) {
	q := fmt.Sprintf("'%s' in parents and name = '%s' and mimeType = '%s' and trashed = false",
		parentID, strings.ReplaceAll(name, "'", "\\'"), googleDriveFolderMime())
	apiURL := googleDriveAPIBase + "/files?q=" + url.QueryEscape(q) + "&fields=files(id,name)&pageSize=1"
	raw, err := d.apiRequest(http.MethodGet, apiURL, nil, "")
	if err != nil {
		return "", err
	}
	var resp struct {
		Files []googleDriveFile `json:"files"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return "", fmt.Errorf("解析 Google Drive 响应失败")
	}
	if len(resp.Files) == 0 {
		return "", ErrNotFound
	}
	return resp.Files[0].ID, nil
}

func (d *GoogleDriveDriver) findChild(parentID, name string) (*googleDriveFile, error) {
	q := fmt.Sprintf("'%s' in parents and name = '%s' and trashed = false",
		parentID, strings.ReplaceAll(name, "'", "\\'"))
	apiURL := googleDriveAPIBase + "/files?q=" + url.QueryEscape(q) + "&fields=files(id,name,mimeType,size,modifiedTime)&pageSize=1"
	raw, err := d.apiRequest(http.MethodGet, apiURL, nil, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Files []googleDriveFile `json:"files"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return nil, fmt.Errorf("解析 Google Drive 响应失败")
	}
	if len(resp.Files) == 0 {
		return nil, ErrNotFound
	}
	return &resp.Files[0], nil
}

func googleDriveFileSize(f *googleDriveFile) int64 {
	if f.Size == "" {
		return 0
	}
	var n int64
	fmt.Sscan(f.Size, &n)
	return n
}

func googleDriveModified(f *googleDriveFile) time.Time {
	if f.ModifiedTime == "" {
		return time.Now().UTC()
	}
	t, err := time.Parse(time.RFC3339, f.ModifiedTime)
	if err != nil {
		return time.Now().UTC()
	}
	return t.UTC()
}

func (d *GoogleDriveDriver) List(dirPath string) ([]FileItem, error) {
	folderID, err := d.resolveFolderID(d.remotePath(dirPath))
	if err != nil {
		return nil, err
	}
	q := fmt.Sprintf("'%s' in parents and trashed = false", folderID)
	apiURL := googleDriveAPIBase + "/files?q=" + url.QueryEscape(q) + "&fields=files(id,name,mimeType,size,modifiedTime)&pageSize=1000"
	raw, err := d.apiRequest(http.MethodGet, apiURL, nil, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Files []googleDriveFile `json:"files"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return nil, fmt.Errorf("解析 Google Drive 列表失败")
	}
	items := make([]FileItem, 0, len(resp.Files))
	for _, f := range resp.Files {
		isDir := f.MimeType == googleDriveFolderMime()
		vpath := JoinVirtual(dirPath, f.Name)
		item := FileItem{
			Name:     f.Name,
			Path:     vpath,
			Size:     googleDriveFileSize(&f),
			IsDir:    isDir,
			Modified: googleDriveModified(&f),
		}
		if !isDir {
			item.MimeType = f.MimeType
			if item.MimeType == "" {
				item.MimeType = mime.TypeByExtension(filepath.Ext(f.Name))
			}
		}
		items = append(items, item)
	}
	return items, nil
}

func (d *GoogleDriveDriver) Mkdir(dirPath string) error {
	remoteDir := d.remotePath(dirPath)
	parentRemote := ParentVirtual(d.virtualPath(remoteDir))
	parentID, err := d.resolveFolderID(d.remotePath(parentRemote))
	if err != nil {
		return err
	}
	name := filepath.Base(remoteDir)
	payload, _ := json.Marshal(map[string]interface{}{
		"name":     name,
		"mimeType": googleDriveFolderMime(),
		"parents":  []string{parentID},
	})
	_, err = d.apiRequest(http.MethodPost, googleDriveAPIBase+"/files", bytes.NewReader(payload), "application/json")
	if err != nil && strings.Contains(err.Error(), "409") {
		return ErrExists
	}
	return err
}

func (d *GoogleDriveDriver) MkdirAll(dirPath string) error {
	dirPath = NormalizeVirtual(dirPath)
	if dirPath == "/" {
		return nil
	}
	for _, p := range AncestorsVirtual(dirPath) {
		if err := d.Mkdir(p); err != nil {
			if err != ErrExists {
				return err
			}
		}
	}
	return nil
}

func (d *GoogleDriveDriver) SaveFile(dirPath, filename string, data []byte) error {
	return d.SaveFileAt(JoinVirtual(dirPath, filename), data)
}

func (d *GoogleDriveDriver) SaveFileAt(virtualPath string, data []byte) error {
	return d.SaveFileStream(virtualPath, bytes.NewReader(data), int64(len(data)))
}

func (d *GoogleDriveDriver) SaveFileStream(virtualPath string, r io.Reader, size int64) error {
	data, err := ReadAllSized(r, size)
	if err != nil {
		return err
	}
	remotePath := d.remotePath(virtualPath)
	parentRemote := ParentVirtual(d.virtualPath(remotePath))
	if err := d.MkdirAll(parentRemote); err != nil && err != ErrExists {
		return err
	}
	parentID, err := d.resolveFolderID(d.remotePath(parentRemote))
	if err != nil {
		return err
	}
	name := filepath.Base(remotePath)

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	metaHeader := textproto.MIMEHeader{}
	metaHeader.Set("Content-Type", "application/json; charset=UTF-8")
	metaPart, _ := w.CreatePart(metaHeader)
	metaJSON, _ := json.Marshal(map[string]interface{}{
		"name":    name,
		"parents": []string{parentID},
	})
	_, _ = metaPart.Write(metaJSON)
	fileHeader := textproto.MIMEHeader{}
	fileHeader.Set("Content-Type", "application/octet-stream")
	filePart, _ := w.CreatePart(fileHeader)
	_, _ = filePart.Write(data)
	_ = w.Close()

	token, err := d.tokens.accessToken()
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("Google Drive 上传失败 HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return nil
}

func (d *GoogleDriveDriver) statRemote(remotePath string) (*googleDriveFile, error) {
	remotePath = NormalizeVirtual(remotePath)
	parentRemote := ParentVirtual(d.virtualPath(remotePath))
	parentID, err := d.resolveFolderID(d.remotePath(parentRemote))
	if err != nil {
		return nil, err
	}
	return d.findChild(parentID, filepath.Base(remotePath))
}

func (d *GoogleDriveDriver) Delete(paths []string) error {
	for _, p := range paths {
		f, err := d.statRemote(d.remotePath(p))
		if err != nil {
			return err
		}
		_, err = d.apiRequest(http.MethodDelete, googleDriveAPIBase+"/files/"+url.PathEscape(f.ID), nil, "")
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *GoogleDriveDriver) Rename(oldPath, newPath string) error {
	f, err := d.statRemote(d.remotePath(oldPath))
	if err != nil {
		return err
	}
	newName := filepath.Base(d.remotePath(newPath))
	payload, _ := json.Marshal(map[string]string{"name": newName})
	_, err = d.apiRequest(http.MethodPatch, googleDriveAPIBase+"/files/"+url.PathEscape(f.ID), bytes.NewReader(payload), "application/json")
	return err
}

func (d *GoogleDriveDriver) Copy(srcPath, destDir string) error {
	data, item, err := d.readAll(d.remotePath(srcPath))
	if err != nil {
		return err
	}
	dest := JoinVirtual(destDir, item.Name)
	return d.SaveFileAt(dest, data)
}

func (d *GoogleDriveDriver) Move(srcPath, destDir string) error {
	data, item, err := d.readAll(d.remotePath(srcPath))
	if err != nil {
		return err
	}
	dest := JoinVirtual(destDir, item.Name)
	if err := d.SaveFileAt(dest, data); err != nil {
		return err
	}
	return d.Delete([]string{srcPath})
}

func (d *GoogleDriveDriver) readAll(remotePath string) ([]byte, *FileItem, error) {
	f, err := d.statRemote(remotePath)
	if err != nil {
		return nil, nil, err
	}
	if f.MimeType == googleDriveFolderMime() {
		return nil, nil, ErrNotFound
	}
	raw, err := d.apiRequest(http.MethodGet, googleDriveAPIBase+"/files/"+url.PathEscape(f.ID)+"?alt=media", nil, "")
	if err != nil {
		return nil, nil, err
	}
	item := &FileItem{
		Name:     f.Name,
		Path:     d.virtualPath(remotePath),
		Size:     googleDriveFileSize(f),
		IsDir:    false,
		Modified: googleDriveModified(f),
		MimeType: f.MimeType,
	}
	return raw, item, nil
}

func (d *GoogleDriveDriver) Open(filePath string) (string, *FileItem, error) {
	return "", nil, ErrUnsupported
}

func (d *GoogleDriveDriver) ReadFile(filePath string) (io.ReadCloser, *FileItem, error) {
	data, item, err := d.readAll(d.remotePath(filePath))
	if err != nil {
		return nil, nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), item, nil
}

func (d *GoogleDriveDriver) Test() error {
	_, err := d.List("/")
	return err
}

func (m *Manager) newGoogleDriveDriver(s *models.Storage) (Driver, error) {
	cfg := parseConfig[CloudStorageConfig](s.Config)
	app, err := m.cloudApp("google")
	if err != nil {
		return nil, err
	}
	return NewGoogleDriveDriver(GoogleDriveOptions{
		StorageID: s.ID, DB: m.DB, Config: cfg,
		ClientID: app.ClientID, ClientSecret: app.ClientSecret,
	})
}
