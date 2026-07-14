package handlers

import (
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type FileHandler struct {
	DB             *gorm.DB
	Manager        *storage.Manager
	Perm           *services.PermissionService
	Events         *services.EventBus
	Cfg            *config.Config
	UploadSessions *services.UploadSessionService
}

type fileDeleteReq struct {
	StorageID string   `json:"storage_id" binding:"required"`
	Paths     []string `json:"paths" binding:"required"`
}

type fileMkdirReq struct {
	StorageID string `json:"storage_id" binding:"required"`
	Path      string `json:"path" binding:"required"`
}

type fileRenameReq struct {
	StorageID string `json:"storage_id" binding:"required"`
	OldPath   string `json:"old_path" binding:"required"`
	NewPath   string `json:"new_path" binding:"required"`
}

func (h *FileHandler) loadStorage(c *gin.Context, storageID string) (*models.Storage, storage.Driver, error) {
	id, err := strconv.ParseUint(storageID, 10, 64)
	if err != nil {
		return nil, nil, storage.ErrNotFound
	}
	item, err := h.Manager.GetStorage(uint(id))
	if err != nil {
		return nil, nil, err
	}
	user := middleware.CurrentUser(c)
	if !user.IsAdmin() && !item.IsEnabled() {
		return nil, nil, storage.ErrNotFound
	}
	if !middleware.CanPath(c, h.Perm, user, uint(id), "/", services.PermList) {
		return nil, nil, storage.ErrNotFound
	}
	driver, err := h.Manager.DriverFor(item)
	if err != nil {
		return nil, nil, err
	}
	return item, driver, nil
}

func (h *FileHandler) mapErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, storage.ErrNotFound):
		response.BizFail(c, "文件或目录不存在", 404)
	case errors.Is(err, storage.ErrExists):
		response.BizFail(c, "同名项已存在", 409)
	case errors.Is(err, storage.ErrNotEmpty):
		response.BizFail(c, "目录非空，无法删除", 400)
	case errors.Is(err, storage.ErrPathTraversal):
		response.BizFail(c, "非法路径", 400)
	case errors.Is(err, storage.ErrUnsupported):
		response.BizFail(c, "不支持的存储驱动", 400)
	default:
		response.BizFail(c, err.Error(), 500)
	}
}

func (h *FileHandler) List(c *gin.Context) {
	storageID := c.Query("storage_id")
	dirPath := storage.NormalizeVirtual(c.Query("path"))
	if storageID == "" {
		response.BizFail(c, "缺少 storage_id", 400)
		return
	}
	_, driver, err := h.loadStorage(c, storageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), dirPath, services.PermList) {
		response.BizFail(c, "无权列出目录", 403)
		return
	}
	items, err := driver.List(dirPath)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	out := make([]gin.H, 0, len(items))
	tc, _ := middleware.TokenConstraints(c)
	visible := h.Perm.FilterVisibleItemsWithToken(user, uint(sid), dirPath, items, tc)
	for _, item := range visible {
		out = append(out, storage.FileItemOut(item))
	}
	response.OK(c, gin.H{"path": dirPath, "items": out}, "")
}

func (h *FileHandler) Upload(c *gin.Context) {
	storageID := c.PostForm("storage_id")
	dirPath := storage.NormalizeVirtual(c.PostForm("path"))
	relativePath := strings.TrimSpace(c.PostForm("relative_path"))
	if storageID == "" {
		response.BizFail(c, "缺少 storage_id", 400)
		return
	}
	file, err := c.FormFile("file")
	if err != nil {
		response.BizFail(c, "缺少上传文件", 400)
		return
	}
	f, err := file.Open()
	if err != nil {
		response.BizFail(c, "读取文件失败", 400)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		response.BizFail(c, "读取文件失败", 400)
		return
	}
	st, driver, err := h.loadStorage(c, storageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	var targetPath string
	if relativePath != "" {
		relativePath = strings.Trim(relativePath, "/\\")
		if relativePath == "" || strings.Contains(relativePath, "..") {
			response.BizFail(c, "非法相对路径", 400)
			return
		}
		targetPath = storage.JoinVirtual(dirPath, relativePath)
	} else {
		targetPath = storage.JoinVirtual(dirPath, file.Filename)
	}
	if !middleware.CanPath(c, h.Perm, user, uint(sid), targetPath, services.PermCreate) {
		response.BizFail(c, "无权上传", 403)
		return
	}
	parent := storage.ParentVirtual(targetPath)
	if parent != "/" {
		if err := driver.MkdirAll(parent); err != nil {
			h.mapErr(c, err)
			return
		}
	}
	if err := driver.SaveFileAt(targetPath, data); err != nil {
		h.mapErr(c, err)
		return
	}
	services.LogAction(h.DB, c, "file", "ok", "file.upload", &user, st.Name+":"+targetPath)
	h.emitFileEvent("file.upload", c, st, targetPath, file.Filename, nil)
	response.OK(c, gin.H{"path": targetPath}, "上传成功")
}

func (h *FileHandler) Download(c *gin.Context) {
	storageID := c.Query("storage_id")
	filePath := storage.NormalizeVirtual(c.Query("path"))
	if storageID == "" || filePath == "/" {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), filePath, services.PermRead) {
		response.BizFail(c, "无权下载", 403)
		return
	}
	_, driver, err := h.loadStorage(c, storageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	localPath, item, err := driver.Open(filePath)
	if err == nil && localPath != "" {
		c.Header("Content-Disposition", "attachment; filename=\""+item.Name+"\"")
		if item.MimeType != "" {
			c.Header("Content-Type", item.MimeType)
		} else {
			c.Header("Content-Type", "application/octet-stream")
		}
		c.File(localPath)
		return
	}
	rc, item, err := driver.ReadFile(filePath)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	defer rc.Close()
	c.Header("Content-Disposition", "attachment; filename=\""+item.Name+"\"")
	if item.MimeType != "" {
		c.Header("Content-Type", item.MimeType)
	} else {
		c.Header("Content-Type", "application/octet-stream")
	}
	_, _ = io.Copy(c.Writer, rc)
}

func (h *FileHandler) Delete(c *gin.Context) {
	var req fileDeleteReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	st, driver, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	paths := make([]string, 0, len(req.Paths))
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	for _, p := range req.Paths {
		p = storage.NormalizeVirtual(p)
		if !middleware.CanPath(c, h.Perm, user, uint(sid), p, services.PermDelete) {
			response.BizFail(c, "无权删除部分文件", 403)
			return
		}
		paths = append(paths, p)
	}
	if err := driver.Delete(paths); err != nil {
		h.mapErr(c, err)
		return
	}
	services.LogAction(h.DB, c, "file", "ok", "file.delete", &user, st.Name+":"+strings.Join(paths, ","))
	for _, p := range paths {
		h.emitFileEvent("file.delete", c, st, p, storage.BaseName(p), nil)
	}
	response.OK(c, nil, "已删除")
}

func (h *FileHandler) Mkdir(c *gin.Context) {
	var req fileMkdirReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	st, driver, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	dirPath := storage.NormalizeVirtual(req.Path)
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), dirPath, services.PermMkdir) {
		response.BizFail(c, "无权创建目录", 403)
		return
	}
	if err := driver.Mkdir(dirPath); err != nil {
		h.mapErr(c, err)
		return
	}
	services.LogAction(h.DB, c, "file", "ok", "file.mkdir", &user, st.Name+":"+dirPath)
	response.OK(c, gin.H{"path": dirPath}, "已创建")
}

func (h *FileHandler) Rename(c *gin.Context) {
	var req fileRenameReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	st, driver, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	oldPath := storage.NormalizeVirtual(req.OldPath)
	newPath := storage.NormalizeVirtual(req.NewPath)
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), oldPath, services.PermRename) {
		response.BizFail(c, "无权重命名", 403)
		return
	}
	oldParent := storage.ParentVirtual(oldPath)
	newParent := storage.ParentVirtual(newPath)
	if newParent != oldParent && !middleware.CanPath(c, h.Perm, user, uint(sid), newParent, services.PermCreate) {
		response.BizFail(c, "无权重命名到目标位置", 403)
		return
	}
	if err := driver.Rename(oldPath, newPath); err != nil {
		h.mapErr(c, err)
		return
	}
	services.LogAction(h.DB, c, "file", "ok", "file.rename", &user, st.Name+":"+oldPath+"->"+newPath)
	h.emitFileEvent("file.rename", c, st, oldPath, storage.BaseName(oldPath), map[string]interface{}{
		"old_path": oldPath,
		"new_path": newPath,
	})
	response.OK(c, gin.H{"path": newPath}, "已重命名")
}

type fileBatchPathReq struct {
	StorageID string   `json:"storage_id" binding:"required"`
	SrcPaths  []string `json:"src_paths" binding:"required"`
	DestDir   string   `json:"dest_dir" binding:"required"`
}

func (h *FileHandler) Copy(c *gin.Context) {
	var req fileBatchPathReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	st, driver, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	destDir := storage.NormalizeVirtual(req.DestDir)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), destDir, services.PermCreate) {
		response.BizFail(c, "无权复制到目标目录", 403)
		return
	}
	for _, p := range req.SrcPaths {
		p = storage.NormalizeVirtual(p)
		if !middleware.CanPath(c, h.Perm, user, uint(sid), p, services.PermRead) {
			response.BizFail(c, "无权复制部分文件", 403)
			return
		}
	}
	for _, p := range req.SrcPaths {
		src := storage.NormalizeVirtual(p)
		if err := driver.Copy(src, destDir); err != nil {
			h.mapErr(c, err)
			return
		}
		newPath := storage.JoinVirtual(destDir, storage.BaseName(src))
		h.emitFileEvent("file.upload", c, st, newPath, storage.BaseName(newPath), nil)
	}
	services.LogAction(h.DB, c, "file", "ok", "file.copy", &user, st.Name+":"+strings.Join(req.SrcPaths, ","))
	response.OK(c, nil, "已复制")
}

func (h *FileHandler) Move(c *gin.Context) {
	var req fileBatchPathReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	st, driver, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	destDir := storage.NormalizeVirtual(req.DestDir)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), destDir, services.PermCreate) {
		response.BizFail(c, "无权移动到目标目录", 403)
		return
	}
	for _, p := range req.SrcPaths {
		p = storage.NormalizeVirtual(p)
		if !middleware.CanPath(c, h.Perm, user, uint(sid), p, services.PermRename) {
			response.BizFail(c, "无权移动部分文件", 403)
			return
		}
	}
	for _, p := range req.SrcPaths {
		oldPath := storage.NormalizeVirtual(p)
		newPath := storage.JoinVirtual(destDir, storage.BaseName(oldPath))
		if err := driver.Move(oldPath, destDir); err != nil {
			h.mapErr(c, err)
			return
		}
		h.emitFileEvent("file.move", c, st, newPath, storage.BaseName(newPath), map[string]interface{}{
			"old_path": oldPath,
			"new_path": newPath,
		})
	}
	services.LogAction(h.DB, c, "file", "ok", "file.move", &user, st.Name+":"+strings.Join(req.SrcPaths, ","))
	response.OK(c, nil, "已移动")
}

func (h *FileHandler) Info(c *gin.Context) {
	storageID := c.Query("storage_id")
	filePath := storage.NormalizeVirtual(c.Query("path"))
	if storageID == "" || filePath == "/" {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(storageID, 10, 64)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), filePath, services.PermRead) {
		response.BizFail(c, "无权查看", 403)
		return
	}
	_, driver, err := h.loadStorage(c, storageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	parent := storage.ParentVirtual(filePath)
	name := storage.BaseName(filePath)
	items, err := driver.List(parent)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	for _, item := range items {
		if item.Path == filePath || item.Name == name {
			response.OK(c, storage.FileItemOut(item), "")
			return
		}
	}
	response.BizFail(c, "文件不存在", 404)
}
