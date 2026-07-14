package handlers

import (
	"io"
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
)

type uploadInitReq struct {
	StorageID    string `json:"storage_id" binding:"required"`
	Path         string `json:"path"`
	RelativePath string `json:"relative_path"`
	FileName     string `json:"file_name" binding:"required"`
	FileSize     int64  `json:"file_size" binding:"required"`
	ChunkSize    int64  `json:"chunk_size"`
	Fingerprint  string `json:"fingerprint" binding:"required"`
}

func (h *FileHandler) resolveUploadTarget(dirPath, relativePath, fileName string) (string, error) {
	dirPath = storage.NormalizeVirtual(dirPath)
	relativePath = strings.TrimSpace(relativePath)
	if relativePath != "" {
		relativePath = strings.Trim(relativePath, "/\\")
		if relativePath == "" || strings.Contains(relativePath, "..") {
			return "", errBadRelativePath
		}
		return storage.JoinVirtual(dirPath, relativePath), nil
	}
	if fileName == "" || strings.Contains(fileName, "/") || strings.Contains(fileName, `\`) || strings.Contains(fileName, "..") {
		return "", errBadFileName
	}
	return storage.JoinVirtual(dirPath, fileName), nil
}

var (
	errBadRelativePath = errString("非法相对路径")
	errBadFileName     = errString("非法文件名")
)

type errString string

func (e errString) Error() string { return string(e) }

func (h *FileHandler) UploadInit(c *gin.Context) {
	if h.UploadSessions == nil {
		response.BizFail(c, "分片上传未启用", 500)
		return
	}
	var req uploadInitReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if req.FileSize < 0 {
		response.BizFail(c, "非法文件大小", 400)
		return
	}
	targetPath, err := h.resolveUploadTarget(req.Path, req.RelativePath, req.FileName)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	st, _, err := h.loadStorage(c, req.StorageID)
	if err != nil {
		h.mapErr(c, err)
		return
	}
	user := middleware.CurrentUser(c)
	sid, _ := strconv.ParseUint(req.StorageID, 10, 64)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), targetPath, services.PermCreate) {
		response.BizFail(c, "无权上传", 403)
		return
	}
	sess, uploaded, err := h.UploadSessions.Init(services.InitParams{
		UserID:      user.ID,
		StorageID:   st.ID,
		TargetPath:  targetPath,
		FileName:    req.FileName,
		FileSize:    req.FileSize,
		ChunkSize:   req.ChunkSize,
		Fingerprint: strings.TrimSpace(req.Fingerprint),
	})
	if err != nil {
		response.BizFail(c, "创建上传会话失败: "+err.Error(), 500)
		return
	}
	response.OK(c, gin.H{
		"upload_id":    sess.ID,
		"chunk_size":   sess.ChunkSize,
		"total_chunks": sess.TotalChunks,
		"uploaded":     uploaded,
		"file_size":    sess.FileSize,
		"target_path":  sess.TargetPath,
	}, "")
}

func (h *FileHandler) UploadStatus(c *gin.Context) {
	if h.UploadSessions == nil {
		response.BizFail(c, "分片上传未启用", 500)
		return
	}
	user := middleware.CurrentUser(c)
	sess, err := h.UploadSessions.GetOwned(c.Param("id"), user.ID)
	if err != nil {
		response.BizFail(c, "上传会话不存在", 404)
		return
	}
	uploaded, _ := h.UploadSessions.ListUploaded(sess.ID, sess.TotalChunks)
	response.OK(c, gin.H{
		"upload_id":    sess.ID,
		"chunk_size":   sess.ChunkSize,
		"total_chunks": sess.TotalChunks,
		"uploaded":     uploaded,
		"file_size":    sess.FileSize,
		"status":       sess.Status,
		"target_path":  sess.TargetPath,
	}, "")
}

func (h *FileHandler) UploadChunk(c *gin.Context) {
	if h.UploadSessions == nil {
		response.BizFail(c, "分片上传未启用", 500)
		return
	}
	user := middleware.CurrentUser(c)
	sess, err := h.UploadSessions.GetOwned(c.Param("id"), user.ID)
	if err != nil {
		response.BizFail(c, "上传会话不存在", 404)
		return
	}
	if sess.Status != "active" {
		response.BizFail(c, "上传会话已结束", 400)
		return
	}
	index, err := strconv.Atoi(c.Param("index"))
	if err != nil {
		response.BizFail(c, "非法分片序号", 400)
		return
	}
	want := services.ExpectedChunkSize(sess.FileSize, sess.ChunkSize, index, sess.TotalChunks)
	if want < 0 {
		response.BizFail(c, "非法分片序号", 400)
		return
	}
	var body io.Reader = c.Request.Body
	var n int64
	if c.ContentType() != "" && strings.HasPrefix(c.ContentType(), "multipart/") {
		file, ferr := c.FormFile("chunk")
		if ferr != nil {
			file, ferr = c.FormFile("file")
		}
		if ferr != nil {
			response.BizFail(c, "缺少分片数据", 400)
			return
		}
		n = file.Size
		f, oerr := file.Open()
		if oerr != nil {
			response.BizFail(c, "读取分片失败", 400)
			return
		}
		defer f.Close()
		body = f
	} else {
		if cl := c.Request.ContentLength; cl >= 0 {
			n = cl
		} else {
			response.BizFail(c, "缺少 Content-Length", 400)
			return
		}
	}
	if err := h.UploadSessions.SaveChunk(sess, index, body, n); err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	uploaded, _ := h.UploadSessions.ListUploaded(sess.ID, sess.TotalChunks)
	response.OK(c, gin.H{"uploaded": uploaded}, "")
}

func (h *FileHandler) UploadComplete(c *gin.Context) {
	if h.UploadSessions == nil {
		response.BizFail(c, "分片上传未启用", 500)
		return
	}
	user := middleware.CurrentUser(c)
	sess, err := h.UploadSessions.GetOwned(c.Param("id"), user.ID)
	if err != nil {
		response.BizFail(c, "上传会话不存在", 404)
		return
	}
	if sess.Status != "active" {
		response.BizFail(c, "上传会话已结束", 400)
		return
	}
	st, driver, err := h.loadStorage(c, strconv.FormatUint(uint64(sess.StorageID), 10))
	if err != nil {
		h.mapErr(c, err)
		return
	}
	if !middleware.CanPath(c, h.Perm, user, sess.StorageID, sess.TargetPath, services.PermCreate) {
		response.BizFail(c, "无权上传", 403)
		return
	}
	parent := storage.ParentVirtual(sess.TargetPath)
	if parent != "/" {
		if err := driver.MkdirAll(parent); err != nil {
			h.mapErr(c, err)
			return
		}
	}
	merged, err := h.UploadSessions.OpenMerged(sess)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	defer merged.Close()
	if err := driver.SaveFileStream(sess.TargetPath, merged, sess.FileSize); err != nil {
		h.mapErr(c, err)
		return
	}
	_ = h.UploadSessions.MarkCompleted(sess.ID)
	h.UploadSessions.CleanupCompleted(sess.ID)
	services.LogAction(h.DB, c, "file", "ok", "file.upload", &user, st.Name+":"+sess.TargetPath)
	h.emitFileEvent("file.upload", c, st, sess.TargetPath, sess.FileName, nil)
	response.OK(c, gin.H{"path": sess.TargetPath}, "上传成功")
}

func (h *FileHandler) UploadAbort(c *gin.Context) {
	if h.UploadSessions == nil {
		response.BizFail(c, "分片上传未启用", 500)
		return
	}
	user := middleware.CurrentUser(c)
	if err := h.UploadSessions.Abort(c.Param("id"), user.ID); err != nil {
		response.BizFail(c, "上传会话不存在", 404)
		return
	}
	response.OK(c, gin.H{}, "已取消")
}
