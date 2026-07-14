package handlers

import (
	"archive/zip"
	"io"
	"net/url"
	"path"
	"strings"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
)

func lookupFileItem(driver storage.Driver, filePath string) (*storage.FileItem, error) {
	filePath = storage.NormalizeVirtual(filePath)
	if filePath == "/" {
		return &storage.FileItem{Name: "/", Path: "/", IsDir: true}, nil
	}
	parent := storage.ParentVirtual(filePath)
	items, err := driver.List(parent)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].Path == filePath {
			return &items[i], nil
		}
	}
	return nil, storage.ErrNotFound
}

func shareChildPayload(shareRoot string, fi storage.FileItem) gin.H {
	rel, _ := storage.RelVirtual(shareRoot, fi.Path)
	return gin.H{
		"name":      fi.Name,
		"rel_path":  rel,
		"size":      fi.Size,
		"is_dir":    fi.IsDir,
		"modified":  storage.FormatModified(fi.Modified),
		"mime_type": fi.MimeType,
	}
}

func (h *ShareHandler) authorizePublicShare(c *gin.Context) (*models.ShareLink, bool) {
	token := c.Param("token")
	item, err := h.loadShare(token)
	if err != nil {
		response.BizFail(c, "分享不存在或已失效", 404)
		return nil, false
	}
	if item.PasswordHash != "" {
		var req shareAccessReq
		_ = c.ShouldBindJSON(&req)
		pwd := strings.ToUpper(strings.TrimSpace(req.Password))
		if pwd == "" {
			pwd = sharePasswordFromQuery(c)
		}
		if pwd == "" {
			response.OK(c, h.mergeSharer(gin.H{"need_password": true}, item.CreatedBy), "")
			return nil, false
		}
		if !security.VerifyPassword(pwd, item.PasswordHash) {
			response.BizFail(c, "密码错误", 403)
			return nil, false
		}
	}
	return item, true
}

func (h *ShareHandler) authorizePublicShareStrict(c *gin.Context) (*models.ShareLink, bool) {
	token := c.Param("token")
	item, err := h.loadShare(token)
	if err != nil {
		response.BizFail(c, "分享不存在或已失效", 404)
		return nil, false
	}
	if item.PasswordHash != "" {
		pwd := sharePasswordFromQuery(c)
		if pwd == "" || !security.VerifyPassword(pwd, item.PasswordHash) {
			response.BizFail(c, "需要正确密码", 403)
			return nil, false
		}
	}
	return item, true
}

func (h *ShareHandler) openShareDriver(c *gin.Context, item *models.ShareLink) (*models.Storage, storage.Driver, bool) {
	st, err := h.Manager.GetStorage(item.StorageID)
	if err != nil {
		response.BizFail(c, "存储源不存在", 404)
		return nil, nil, false
	}
	driver, err := h.Manager.DriverFor(st)
	if err != nil {
		response.BizFail(c, "读取失败", 500)
		return nil, nil, false
	}
	return st, driver, true
}

func contentDispositionAttachment(filename string) string {
	safe := strings.ReplaceAll(filename, `"`, "")
	if safe == "" {
		safe = "download"
	}
	encoded := url.PathEscape(safe)
	return `attachment; filename="` + safe + `"; filename*=UTF-8''` + encoded
}

func writeZipTree(zw *zip.Writer, driver storage.Driver, absDir, zipPrefix string) error {
	items, err := driver.List(absDir)
	if err != nil {
		return err
	}
	for _, fi := range items {
		entryName := fi.Name
		if zipPrefix != "" {
			entryName = path.Join(zipPrefix, fi.Name)
		}
		if fi.IsDir {
			if err := writeZipTree(zw, driver, fi.Path, entryName); err != nil {
				return err
			}
			continue
		}
		rc, _, err := driver.ReadFile(fi.Path)
		if err != nil {
			continue
		}
		w, err := zw.Create(entryName)
		if err != nil {
			rc.Close()
			continue
		}
		_, _ = io.Copy(w, rc)
		rc.Close()
	}
	return nil
}

func (h *ShareHandler) PublicPack(c *gin.Context) {
	item, ok := h.authorizePublicShareStrict(c)
	if !ok {
		return
	}
	_, driver, ok := h.openShareDriver(c, item)
	if !ok {
		return
	}
	shareRoot := storage.NormalizeVirtual(item.Path)
	target, err := storage.ResolveUnderVirtual(shareRoot, c.Query("path"))
	if err != nil {
		response.BizFail(c, "非法路径", 400)
		return
	}
	fi, err := lookupFileItem(driver, target)
	if err != nil {
		response.BizFail(c, "文件不存在", 404)
		return
	}
	if !fi.IsDir {
		response.BizFail(c, "仅支持打包目录", 400)
		return
	}
	zipName := fi.Name + ".zip"
	if zipName == "/.zip" || zipName == ".zip" {
		zipName = "download.zip"
	}
	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", contentDispositionAttachment(zipName))
	zw := zip.NewWriter(c.Writer)
	defer zw.Close()
	if err := writeZipTree(zw, driver, target, ""); err != nil {
		return
	}
	h.DB.Model(item).Update("download_count", item.DownloadCount+1)
}
