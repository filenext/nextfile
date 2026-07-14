package handlers

import (
	"archive/zip"
	"io"
	"path/filepath"
	"strconv"
	"time"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
)

func streamFile(c *gin.Context, driver storage.Driver, filePath string, attachment bool) {
	localPath, item, err := driver.Open(filePath)
	if err == nil && localPath != "" {
		if attachment {
			c.Header("Content-Disposition", "attachment; filename=\""+item.Name+"\"")
		} else {
			c.Header("Content-Disposition", "inline; filename=\""+item.Name+"\"")
		}
		if item.MimeType != "" {
			c.Header("Content-Type", item.MimeType)
		}
		c.File(localPath)
		return
	}
	rc, item, err := driver.ReadFile(filePath)
	if err != nil {
		response.BizFail(c, "读取文件失败", 500)
		return
	}
	defer rc.Close()
	if attachment {
		c.Header("Content-Disposition", "attachment; filename=\""+item.Name+"\"")
	} else {
		c.Header("Content-Disposition", "inline; filename=\""+item.Name+"\"")
	}
	if item.MimeType != "" {
		c.Header("Content-Type", item.MimeType)
	} else {
		c.Header("Content-Type", "application/octet-stream")
	}
	_, _ = io.Copy(c.Writer, rc)
}

func (h *FileHandler) trySignedAccess(c *gin.Context, storageID, filePath string) bool {
	sign := c.Query("sign")
	expStr := c.Query("exp")
	if sign == "" || expStr == "" {
		return false
	}
	exp, err := security.ParseExp(expStr)
	if err != nil {
		return false
	}
	return security.VerifyFileURL(h.Cfg.SecretKey, storageID, filePath, sign, exp)
}

func (h *FileHandler) DirectLink(c *gin.Context) {
	var req struct {
		StorageID string `json:"storage_id" binding:"required"`
		Path      string `json:"path" binding:"required"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	path := storage.NormalizeVirtual(req.Path)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), path, services.PermShare) {
		response.BizFail(c, "无权生成直链", 403)
		return
	}
	sec := req.ExpiresIn
	if sec <= 0 {
		sec = 3600
	}
	if sec > 86400*7 {
		sec = 86400 * 7
	}
	exp := time.Now().Add(time.Duration(sec) * time.Second)
	sign := security.SignFileURL(h.Cfg.SecretKey, req.StorageID, path, exp)
	url := "/api/public/files/download?storage_id=" + req.StorageID +
		"&path=" + path + "&exp=" + strconv.FormatInt(exp.Unix(), 10) + "&sign=" + sign
	response.OK(c, gin.H{
		"url":        url,
		"expires_at": exp.UTC().Format(time.RFC3339),
	}, "")
}

func (h *FileHandler) PublicDownload(c *gin.Context) {
	storageID := c.Query("storage_id")
	filePath := storage.NormalizeVirtual(c.Query("path"))
	if storageID == "" || filePath == "/" {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if !h.trySignedAccess(c, storageID, filePath) {
		response.BizFail(c, "签名无效或已过期", 403)
		return
	}
	_, driver, err := h.loadStoragePublic(storageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	streamFile(c, driver, filePath, true)
}

func (h *FileHandler) Preview(c *gin.Context) {
	storageID := c.Query("storage_id")
	filePath := storage.NormalizeVirtual(c.Query("path"))
	if storageID == "" || filePath == "/" {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if !h.trySignedAccess(c, storageID, filePath) {
		user := middleware.CurrentUser(c)
		sid, _ := strconv.ParseUint(storageID, 10, 64)
		if !middleware.CanPath(c, h.Perm, user, uint(sid), filePath, services.PermPreview) {
			response.BizFail(c, "无权预览", 403)
			return
		}
	}
	_, driver, err := h.loadStoragePublic(storageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	streamFile(c, driver, filePath, false)
}

func (h *FileHandler) PackDownload(c *gin.Context) {
	var req fileDeleteReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	for _, p := range req.Paths {
		if !middleware.CanPath(c, h.Perm, user, uint(sid), storage.NormalizeVirtual(p), services.PermRead) {
			response.BizFail(c, "无权下载部分文件", 403)
			return
		}
	}
	_, driver, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", "attachment; filename=\"download.zip\"")
	zw := zip.NewWriter(c.Writer)
	defer zw.Close()
	for _, p := range req.Paths {
		p = storage.NormalizeVirtual(p)
		rc, item, err := driver.ReadFile(p)
		if err != nil {
			continue
		}
		name := filepath.Base(item.Name)
		w, err := zw.Create(name)
		if err != nil {
			rc.Close()
			continue
		}
		_, _ = io.Copy(w, rc)
		rc.Close()
	}
}

func (h *FileHandler) loadStoragePublic(storageID string) (*models.Storage, storage.Driver, error) {
	id, err := strconv.ParseUint(storageID, 10, 64)
	if err != nil {
		return nil, nil, storage.ErrNotFound
	}
	item, err := h.Manager.GetStorage(uint(id))
	if err != nil {
		return nil, nil, err
	}
	if !item.IsEnabled() {
		return nil, nil, storage.ErrNotFound
	}
	driver, err := h.Manager.DriverFor(item)
	if err != nil {
		return nil, nil, err
	}
	return item, driver, nil
}

func (h *FileHandler) emitFileEvent(eventType string, c *gin.Context, st *models.Storage, path string, name string, extra map[string]interface{}) {
	if h.Events == nil {
		return
	}
	user := middleware.CurrentUser(c)
	payload := map[string]interface{}{
		"storage_id":   st.ID,
		"storage_name": st.Name,
		"path":         path,
		"name":         name,
	}
	for k, v := range extra {
		payload[k] = v
	}
	h.Events.Emit(eventType, &user, payload)
}

func (h *FileHandler) CloudShare(c *gin.Context) {
	var req struct {
		StorageID  string `json:"storage_id" binding:"required"`
		Path       string `json:"path" binding:"required"`
		PeriodDays int    `json:"period_days"`
		Password   string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	filePath := storage.NormalizeVirtual(req.Path)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), filePath, services.PermShare) {
		response.BizFail(c, "无权创建分享", 403)
		return
	}
	st, driver, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	cs, ok := storage.AsCloudShareDriver(driver)
	if !ok {
		response.BizFail(c, "当前存储源不支持云盘原生分享", 400)
		return
	}
	result, err := cs.CreateCloudShare(filePath, req.PeriodDays, req.Password)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	services.LogAction(h.DB, c, "share", "ok", "file.cloud_share", &user, st.Name+":"+filePath)
	response.OK(c, result, "分享链接已创建")
}
