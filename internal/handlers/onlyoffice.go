package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ai-file/server/internal/config"
	"github.com/ai-file/server/internal/middleware"
	"github.com/ai-file/server/internal/response"
	"github.com/ai-file/server/internal/security"
	"github.com/ai-file/server/internal/services"
	"github.com/ai-file/server/internal/settings"
	"github.com/gin-gonic/gin"
)

type OnlyOfficeHandler struct {
	FileH *FileHandler
	OO    *services.OnlyOfficeService
	Cfg   *config.Config
}

func (h *OnlyOfficeHandler) EditorConfig(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := c.Query("path")
	if storageID == "" || path == "" {
		response.BizFail(c, "缺少参数", 422)
		return
	}
	item, driver, err := h.FileH.loadStorage(c, storageID)
	if err != nil {
		h.FileH.mapErr(c, err)
		return
	}
	user := middleware.CurrentUser(c)
	if !h.FileH.Perm.Can(user, item.ID, path, services.PermWrite) {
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
	localPath, fileItem, err := driver.Open(path)
	if err != nil {
		h.FileH.mapErr(c, err)
		return
	}
	modTime := time.Now()
	if fileItem != nil && !fileItem.Modified.IsZero() {
		modTime = fileItem.Modified
	}
	baseURL := publicBaseURL(c)
	fileToken := security.SignFileAccess(item.ID, path, h.Cfg.SecretKey, 24*time.Hour)
	docURL := fmt.Sprintf("%s/api/public/files/onlyoffice-download?storage_id=%d&path=%s&access=%s",
		baseURL, item.ID, urlQueryEscape(path), fileToken)
	cbToken := security.SignFileAccess(item.ID, path, h.Cfg.SecretKey, 48*time.Hour)
	callbackURL := fmt.Sprintf("%s/api/files/onlyoffice/callback?storage_id=%d&path=%s&access=%s",
		baseURL, item.ID, urlQueryEscape(path), cbToken)
	fileKey := services.OnlyOfficeFileKey(item.ID, path, modTime)
	_ = localPath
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
	path := c.Query("path")
	access := c.Query("access")
	sid, err := strconv.ParseUint(storageIDStr, 10, 64)
	if err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	verifiedID, verifiedPath, ok := security.VerifyFileAccess(access, h.Cfg.SecretKey)
	if !ok || verifiedID != uint(sid) || verifiedPath != path {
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
	path := c.Query("path")
	access := c.Query("access")
	sid, err := strconv.ParseUint(storageIDStr, 10, 64)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	verifiedID, verifiedPath, ok := security.VerifyFileAccess(access, h.Cfg.SecretKey)
	if !ok || verifiedID != uint(sid) || verifiedPath != path {
		c.JSON(http.StatusOK, gin.H{"error": 1})
		return
	}
	ooCfg := settings.LoadOnlyOffice(h.FileH.DB)
	body, _ := io.ReadAll(c.Request.Body)
	var payload struct {
		Status int    `json:"status"`
		URL    string `json:"url"`
	}
	_ = json.Unmarshal(body, &payload)
	if payload.Status != 2 && payload.Status != 6 {
		c.JSON(http.StatusOK, gin.H{"error": 0})
		return
	}
	if payload.URL == "" {
		c.JSON(http.StatusOK, gin.H{"error": 0})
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
	localPath, fileItem, err := driver.Open(path)
	if err == nil && localPath != "" {
		size := int64(0)
		if fileItem != nil {
			size = fileItem.Size
		}
		_ = h.OO.SaveRevision(item.ID, path, localPath, size, 0, ooCfg.VersionKeep)
	}
	tmpPath, err := downloadToTemp(payload.URL)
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
	path := c.Query("path")
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	user := middleware.CurrentUser(c)
	if !h.FileH.Perm.Can(user, uint(sid), path, services.PermRead) {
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

func urlQueryEscape(s string) string {
	return strings.ReplaceAll(s, " ", "%20")
}
