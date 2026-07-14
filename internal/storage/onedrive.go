package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

const oneDriveGraphBase = "https://graph.microsoft.com/v1.0/me/drive"

type OneDriveDriver struct {
	tokens   *cloudTokenManager
	basePath string
	http     *http.Client
}

type OneDriveOptions struct {
	StorageID    uint
	DB           *gorm.DB
	Config       CloudStorageConfig
	ClientID     string
	ClientSecret string
}

func NewOneDriveDriver(opts OneDriveOptions) (*OneDriveDriver, error) {
	if strings.TrimSpace(opts.Config.AccessToken) == "" {
		return nil, fmt.Errorf("OneDrive 未授权，请先完成 OAuth 授权")
	}
	if strings.TrimSpace(opts.ClientID) == "" || strings.TrimSpace(opts.ClientSecret) == "" {
		return nil, fmt.Errorf("请先在「云盘对接」中配置 OneDrive Client ID / Secret")
	}
	basePath := NormalizeVirtual(opts.Config.RemotePath)
	if basePath == "" {
		basePath = "/"
	}
	cfg := opts.Config
	return &OneDriveDriver{
		tokens: newCloudTokenManager(
			opts.StorageID, opts.DB, cfg, opts.ClientID, opts.ClientSecret,
			"https://login.microsoftonline.com/common/oauth2/v2.0/token",
		),
		basePath: basePath,
		http:     &http.Client{Timeout: 120 * time.Second},
	}, nil
}

func (d *OneDriveDriver) remotePath(virtualPath string) string {
	return cloudRemotePath(d.basePath, virtualPath)
}

func (d *OneDriveDriver) virtualPath(remotePath string) string {
	return cloudVirtualPath(d.basePath, remotePath)
}

func encodeOneDrivePath(remotePath string) string {
	remotePath = NormalizeVirtual(remotePath)
	if remotePath == "/" {
		return "root"
	}
	segments := strings.Split(strings.TrimPrefix(remotePath, "/"), "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	return "root:/" + strings.Join(segments, "/") + ":"
}

func oneDriveURL(remotePath string, suffix string) string {
	itemPath := encodeOneDrivePath(remotePath)
	u := oneDriveGraphBase + "/" + itemPath
	if suffix != "" {
		u += suffix
	}
	return u
}

type oneDriveItem struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Size             int64     `json:"size"`
	Folder           *struct{} `json:"folder"`
	File             *struct{} `json:"file"`
	LastModifiedDate time.Time `json:"lastModifiedDateTime"`
	ParentReference  struct {
		Path string `json:"path"`
	} `json:"parentReference"`
}

func (d *OneDriveDriver) apiRequest(method, apiURL string, body io.Reader, contentType string) ([]byte, int, error) {
	token, err := d.tokens.accessToken()
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequest(method, apiURL, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, resp.StatusCode, ErrNotFound
	}
	if resp.StatusCode >= 400 {
		return raw, resp.StatusCode, fmt.Errorf("OneDrive API HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return raw, resp.StatusCode, nil
}

func (d *OneDriveDriver) getItem(remotePath string) (*oneDriveItem, error) {
	raw, _, err := d.apiRequest(http.MethodGet, oneDriveURL(remotePath, ""), nil, "")
	if err != nil {
		return nil, err
	}
	var item oneDriveItem
	if json.Unmarshal(raw, &item) != nil {
		return nil, fmt.Errorf("解析 OneDrive 响应失败")
	}
	return &item, nil
}

func (d *OneDriveDriver) List(dirPath string) ([]FileItem, error) {
	remoteDir := d.remotePath(dirPath)
	raw, _, err := d.apiRequest(http.MethodGet, oneDriveURL(remoteDir, "/children"), nil, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Value []oneDriveItem `json:"value"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return nil, fmt.Errorf("解析 OneDrive 列表失败")
	}
	items := make([]FileItem, 0, len(resp.Value))
	for _, entry := range resp.Value {
		vpath := JoinVirtual(dirPath, entry.Name)
		isDir := entry.Folder != nil
		item := FileItem{
			Name:     entry.Name,
			Path:     vpath,
			Size:     entry.Size,
			IsDir:    isDir,
			Modified: entry.LastModifiedDate.UTC(),
		}
		if !isDir {
			item.MimeType = mime.TypeByExtension(filepath.Ext(entry.Name))
		}
		items = append(items, item)
	}
	return items, nil
}

func (d *OneDriveDriver) Mkdir(dirPath string) error {
	remoteDir := d.remotePath(dirPath)
	parent := path.Dir(remoteDir)
	name := path.Base(remoteDir)
	if parent == "." {
		parent = "/"
	}
	apiURL := oneDriveURL(parent, "/children")
	payload, _ := json.Marshal(map[string]interface{}{
		"name":                              name,
		"folder":                            map[string]interface{}{},
		"@microsoft.graph.conflictBehavior": "fail",
	})
	_, _, err := d.apiRequest(http.MethodPost, apiURL, bytes.NewReader(payload), "application/json")
	if err != nil && strings.Contains(err.Error(), "409") {
		return ErrExists
	}
	return err
}

func (d *OneDriveDriver) MkdirAll(dirPath string) error {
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

func (d *OneDriveDriver) SaveFile(dirPath, filename string, data []byte) error {
	return d.SaveFileAt(JoinVirtual(dirPath, filename), data)
}

func (d *OneDriveDriver) SaveFileAt(virtualPath string, data []byte) error {
	return d.SaveFileStream(virtualPath, bytes.NewReader(data), int64(len(data)))
}

func (d *OneDriveDriver) SaveFileStream(virtualPath string, r io.Reader, size int64) error {
	remotePath := d.remotePath(virtualPath)
	parent := path.Dir(remotePath)
	if parent != "/" && parent != "." {
		if err := d.MkdirAll(d.virtualPath(parent)); err != nil {
			return err
		}
	}
	body := r
	if size > 0 {
		body = io.LimitReader(r, size)
	}
	itemPath := oneDriveURL(remotePath, "/content")
	_, _, err := d.apiRequest(http.MethodPut, itemPath, body, "application/octet-stream")
	return err
}

func (d *OneDriveDriver) Delete(paths []string) error {
	for _, p := range paths {
		item, err := d.getItem(d.remotePath(p))
		if err != nil {
			return err
		}
		apiURL := oneDriveGraphBase + "/items/" + url.PathEscape(item.ID)
		_, _, err = d.apiRequest(http.MethodDelete, apiURL, nil, "")
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *OneDriveDriver) Rename(oldPath, newPath string) error {
	item, err := d.getItem(d.remotePath(oldPath))
	if err != nil {
		return err
	}
	newName := path.Base(d.remotePath(newPath))
	apiURL := oneDriveGraphBase + "/items/" + url.PathEscape(item.ID)
	payload, _ := json.Marshal(map[string]string{"name": newName})
	_, _, err = d.apiRequest(http.MethodPatch, apiURL, bytes.NewReader(payload), "application/json")
	return err
}

func (d *OneDriveDriver) Copy(srcPath, destDir string) error {
	data, item, err := d.readAll(d.remotePath(srcPath))
	if err != nil {
		return err
	}
	dest := JoinVirtual(destDir, item.Name)
	return d.SaveFileAt(dest, data)
}

func (d *OneDriveDriver) Move(srcPath, destDir string) error {
	item, err := d.getItem(d.remotePath(srcPath))
	if err != nil {
		return err
	}
	destParent, err := d.getItem(d.remotePath(destDir))
	if err != nil {
		return err
	}
	apiURL := oneDriveGraphBase + "/items/" + url.PathEscape(item.ID)
	payload, _ := json.Marshal(map[string]interface{}{
		"parentReference": map[string]string{"id": destParent.ID},
		"name":            item.Name,
	})
	_, _, err = d.apiRequest(http.MethodPatch, apiURL, bytes.NewReader(payload), "application/json")
	return err
}

func (d *OneDriveDriver) readAll(remotePath string) ([]byte, *FileItem, error) {
	item, err := d.getItem(remotePath)
	if err != nil {
		return nil, nil, err
	}
	if item.Folder != nil {
		return nil, nil, ErrNotFound
	}
	apiURL := oneDriveURL(remotePath, "/content")
	token, err := d.tokens.accessToken()
	if err != nil {
		return nil, nil, err
	}
	req, _ := http.NewRequest(http.MethodGet, apiURL, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, nil, fmt.Errorf("OneDrive 下载失败 HTTP %d", resp.StatusCode)
	}
	fi := &FileItem{
		Name:     item.Name,
		Path:     d.virtualPath(remotePath),
		Size:     item.Size,
		IsDir:    false,
		Modified: item.LastModifiedDate.UTC(),
		MimeType: mime.TypeByExtension(filepath.Ext(item.Name)),
	}
	return data, fi, nil
}

func (d *OneDriveDriver) Open(filePath string) (string, *FileItem, error) {
	return "", nil, ErrUnsupported
}

func (d *OneDriveDriver) ReadFile(filePath string) (io.ReadCloser, *FileItem, error) {
	data, item, err := d.readAll(d.remotePath(filePath))
	if err != nil {
		return nil, nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), item, nil
}

func (d *OneDriveDriver) Test() error {
	_, err := d.List("/")
	return err
}

func (m *Manager) newOneDriveDriver(s *models.Storage) (Driver, error) {
	cfg := parseConfig[CloudStorageConfig](s.Config)
	app, err := m.cloudApp("microsoft")
	if err != nil {
		return nil, err
	}
	return NewOneDriveDriver(OneDriveOptions{
		StorageID: s.ID, DB: m.DB, Config: cfg,
		ClientID: app.ClientID, ClientSecret: app.ClientSecret,
	})
}