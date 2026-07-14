package handlers

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
)

type OnlyOfficeHandler struct {
	FileH *FileHandler
	OO    *services.OnlyOfficeService
	Cfg   *config.Config
}

func (h *OnlyOfficeHandler) Status(c *gin.Context) {
	ooCfg := settings.LoadOnlyOffice(h.FileH.DB)
	enabled := ooCfg.Enabled && strings.TrimSpace(ooCfg.ServerURL) != ""
	response.OK(c, gin.H{"enabled": enabled}, "")
}

func (h *OnlyOfficeHandler) EditorConfig(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	if storageID == "" || path == "/" {
		response.BizFail(c, "缺少参数", 422)
		return
	}
	item, driver, err := h.FileH.loadStorage(c, storageID)
	if err != nil {
		h.FileH.mapErr(c, err)
		return
	}
	user := middleware.CurrentUser(c)
	if !middleware.CanPath(c, h.FileH.Perm, user, item.ID, path, services.PermWrite) {
		response.BizFail(c, "无编辑权限", 403)
		return
	}
	name := filepath.Base(path)
	if !h.OO.IsEditable(name) {
		response.BizFail(c, "该文件类型不支持在线编辑", 400)
		return
	}
	ooCfg := settings.LoadOnlyOffice(h.FileH.DB)
	if !ooCfg.Enabled {
		response.BizFail(c, "ONLYOFFICE 未启用", 400)
		return
	}
	fileItem, err := resolveOfficeFileMeta(driver, path)
	if err != nil {
		h.FileH.mapErr(c, err)
		return
	}
	modTime := time.Now()
	if fileItem != nil && !fileItem.Modified.IsZero() {
		modTime = fileItem.Modified
	}
	baseURL := onlyOfficePublicBase(h.Cfg, ooCfg, c)
	fileToken := security.SignFileAccess(item.ID, path, h.Cfg.SecretKey, 24*time.Hour)
	q := url.Values{}
	q.Set("storage_id", strconv.FormatUint(uint64(item.ID), 10))
	q.Set("path", path)
	q.Set("access", fileToken)
	docURL := fmt.Sprintf("%s/api/public/files/onlyoffice-download?%s", baseURL, q.Encode())
	cbToken := security.SignFileAccess(item.ID, path, h.Cfg.SecretKey, 48*time.Hour)
	cbq := url.Values{}
	cbq.Set("storage_id", strconv.FormatUint(uint64(item.ID), 10))
	cbq.Set("path", path)
	cbq.Set("access", cbToken)
	callbackURL := fmt.Sprintf("%s/api/files/onlyoffice/callback?%s", baseURL, cbq.Encode())
	fileKey := services.OnlyOfficeFileKey(item.ID, path, modTime)
	editorCfg, err := h.OO.BuildEditorConfig(ooCfg, docURL, callbackURL, fileKey, name, user.ID, user.Username)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	response.OK(c, gin.H{
		"server_url": strings.TrimRight(ooCfg.ServerURL, "/"),
		"config":     editorCfg,
	}, "")
}

func (h *OnlyOfficeHandler) PublicDownload(c *gin.Context) {
	storageIDStr := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	access := c.Query("access")
	sid, err := strconv.ParseUint(storageIDStr, 10, 64)
	if err != nil || path == "/" {
		c.Status(http.StatusBadRequest)
		return
	}
	verifiedID, verifiedPath, ok := security.VerifyFileAccess(access, h.Cfg.SecretKey)
	if !ok || verifiedID != uint(sid) || storage.NormalizeVirtual(verifiedPath) != path {
		c.Status(http.StatusForbidden)
		return
	}
	item, err := h.FileH.Manager.GetStorage(uint(sid))
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	driver, err := h.FileH.Manager.DriverFor(item)
	if err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	streamFile(c, driver, path, false)
}

func (h *OnlyOfficeHandler) Callback(c *gin.Context) {
	storageIDStr := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	access := c.Query("access")
	sid, err := strconv.ParseUint(storageIDStr, 10, 64)
	if err != nil || path == "/" {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	verifiedID, verifiedPath, ok := security.VerifyFileAccess(access, h.Cfg.SecretKey)
	if !ok || verifiedID != uint(sid) || storage.NormalizeVirtual(verifiedPath) != path {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	ooCfg := settings.LoadOnlyOffice(h.FileH.DB)
	body, _ := io.ReadAll(c.Request.Body)
	status, fileURL, err := h.OO.ParseCallbackPayload(ooCfg, body, c.GetHeader("Authorization"))
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	// 1=编辑中 4=关闭无改动 等：确认收到即可
	if status != 2 && status != 6 {
		c.JSON(http.StatusOK, gin.H{"error": 0})
		return
	}
	if fileURL == "" {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	item, err := h.FileH.Manager.GetStorage(uint(sid))
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	driver, err := h.FileH.Manager.DriverFor(item)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	saveOfficeRevisionFromDriver(h.OO, driver, item.ID, path, 0, ooCfg.VersionKeep)
	tmpPath, err := downloadToTemp(fileURL)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	defer os.Remove(tmpPath)
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	if err := driver.SaveFileAt(path, data); err != nil {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	c.JSON(http.StatusOK, gin.H{"error": 0})
}

func (h *OnlyOfficeHandler) Revisions(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	user := middleware.CurrentUser(c)
	if !middleware.CanPath(c, h.FileH.Perm, user, uint(sid), path, services.PermRead) {
		response.BizFail(c, "无权限", 403)
		return
	}
	rows, err := h.OO.ListRevisions(uint(sid), path)
	if err != nil {
		response.BizFail(c, "加载版本失败", 500)
		return
	}
	response.OK(c, gin.H{"items": rows}, "")
}

func (h *OnlyOfficeHandler) DownloadRevision(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	ver, err := strconv.Atoi(c.Query("version"))
	if err != nil || ver < 1 {
		response.BizFail(c, "参数错误", 422)
		return
	}
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	user := middleware.CurrentUser(c)
	if !middleware.CanPath(c, h.FileH.Perm, user, uint(sid), path, services.PermRead) {
		response.BizFail(c, "无权限", 403)
		return
	}
	row, err := h.OO.GetRevision(uint(sid), path, ver)
	if err != nil {
		response.BizFail(c, "版本不存在", 404)
		return
	}
	abs := h.OO.RevisionAbsPath(row)
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=\"v%d_%s\"", row.Version, filepath.Base(path)))
	c.File(abs)
}

func (h *OnlyOfficeHandler) RestoreRevision(c *gin.Context) {
	var req struct {
		StorageID string `json:"storage_id" binding:"required"`
		Path      string `json:"path" binding:"required"`
		Version   int    `json:"version" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	path := storage.NormalizeVirtual(req.Path)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	user := middleware.CurrentUser(c)
	if !middleware.CanPath(c, h.FileH.Perm, user, uint(sid), path, services.PermWrite) {
		response.BizFail(c, "无编辑权限", 403)
		return
	}
	row, err := h.OO.GetRevision(uint(sid), path, req.Version)
	if err != nil {
		response.BizFail(c, "版本不存在", 404)
		return
	}
	item, driver, err := h.FileH.loadStorage(c, req.StorageID)
	if err != nil {
		h.FileH.mapErr(c, err)
		return
	}
	ooCfg := settings.LoadOnlyOffice(h.FileH.DB)
	saveOfficeRevisionFromDriver(h.OO, driver, item.ID, path, user.ID, ooCfg.VersionKeep)
	data, err := h.OO.ReadRevisionBytes(row)
	if err != nil {
		response.BizFail(c, "读取版本失败", 500)
		return
	}
	if err := driver.SaveFileAt(path, data); err != nil {
		response.BizFail(c, "恢复失败: "+err.Error(), 500)
		return
	}
	response.OK(c, gin.H{"restored_version": req.Version}, "已恢复到所选版本")
}

func (h *OnlyOfficeHandler) Presence(c *gin.Context) {
	if c.Request.Method == http.MethodGet {
		h.listPresence(c)
		return
	}
	var req struct {
		StorageID string `json:"storage_id" binding:"required"`
		Path      string `json:"path" binding:"required"`
		Action    string `json:"action" binding:"required"` // join | heartbeat | leave
		Cursor    string `json:"cursor"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	path := storage.NormalizeVirtual(req.Path)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	user := middleware.CurrentUser(c)
	if !middleware.CanPath(c, h.FileH.Perm, user, uint(sid), path, services.PermRead) {
		response.BizFail(c, "无权限", 403)
		return
	}
	switch strings.ToLower(req.Action) {
	case "leave":
		services.LeaveOfficePresence(uint(sid), path, user.ID)
	case "join", "heartbeat":
		realName := ""
		if user.RealName != nil {
			realName = *user.RealName
		}
		services.TouchOfficePresence(uint(sid), path, user.ID, user.Username, realName, req.Cursor)
	default:
		response.BizFail(c, "未知 action", 422)
		return
	}
	response.OK(c, gin.H{"editors": services.ListOfficePresence(uint(sid), path)}, "")
}

func (h *OnlyOfficeHandler) listPresence(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	user := middleware.CurrentUser(c)
	if path != "/" {
		if !middleware.CanPath(c, h.FileH.Perm, user, uint(sid), path, services.PermRead) {
			response.BizFail(c, "无权限", 403)
			return
		}
		response.OK(c, gin.H{"editors": services.ListOfficePresence(uint(sid), path)}, "")
		return
	}
	// path=/ 且带 paths= a,b,c 批量查询（文件列表）
	raw := c.Query("paths")
	var paths []string
	if raw != "" {
		for _, p := range strings.Split(raw, ",") {
			p = storage.NormalizeVirtual(p)
			if p != "/" {
				paths = append(paths, p)
			}
		}
	}
	response.OK(c, gin.H{"by_path": services.ListOfficePresenceBatch(uint(sid), paths)}, "")
}

// resolveOfficeFileMeta resolves file metadata for OnlyOffice without requiring a local path.
// Local/NFS drivers use Open; remote drivers (baidu_pan etc.) fall back to List(parent).
func resolveOfficeFileMeta(driver storage.Driver, filePath string) (*storage.FileItem, error) {
	filePath = storage.NormalizeVirtual(filePath)
	if _, item, err := driver.Open(filePath); err == nil && item != nil {
		if item.IsDir {
			return nil, storage.ErrNotFound
		}
		return item, nil
	}
	parent := storage.ParentVirtual(filePath)
	name := storage.BaseName(filePath)
	items, err := driver.List(parent)
	if err != nil {
		return nil, err
	}
	for i := range items {
		it := &items[i]
		if it.IsDir {
			continue
		}
		if storage.NormalizeVirtual(it.Path) == filePath || it.Name == name {
			return it, nil
		}
	}
	return nil, storage.ErrNotFound
}

// saveOfficeRevisionFromDriver backs up the current file before overwrite.
// Prefer Open (local path); on remote drivers download via ReadFile to a temp file.
func saveOfficeRevisionFromDriver(oo *services.OnlyOfficeService, driver storage.Driver, storageID uint, filePath string, userID uint, keep int) {
	localPath, item, err := driver.Open(filePath)
	if err == nil && localPath != "" {
		size := int64(0)
		if item != nil {
			size = item.Size
		}
		_ = oo.SaveRevision(storageID, filePath, localPath, size, userID, keep)
		return
	}
	rc, item, err := driver.ReadFile(filePath)
	if err != nil {
		return
	}
	defer rc.Close()
	f, err := os.CreateTemp("", "oo-rev-*")
	if err != nil {
		return
	}
	tmp := f.Name()
	n, copyErr := io.Copy(f, rc)
	closeErr := f.Close()
	defer os.Remove(tmp)
	if copyErr != nil || closeErr != nil {
		return
	}
	size := n
	if item != nil && item.Size > 0 {
		size = item.Size
	}
	_ = oo.SaveRevision(storageID, filePath, tmp, size, userID, keep)
}

func downloadToTemp(url string) (string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	f, err := os.CreateTemp("", "oo-save-*")
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := io.Copy(f, resp.Body); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func onlyOfficePublicBase(cfg *config.Config, ooCfg settings.OnlyOffice, c *gin.Context) string {
	if base := strings.TrimRight(strings.TrimSpace(ooCfg.CallbackBaseURL), "/"); base != "" {
		return base
	}
	if cfg != nil {
		if base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/"); base != "" {
			return base
		}
	}
	return publicBaseURL(c)
}
