package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type ShareHandler struct {
	DB      *gorm.DB
	Manager *storage.Manager
	Perm    *services.PermissionService
	Cfg     *config.Config
}

type shareCreateReq struct {
	StorageID    string `json:"storage_id" binding:"required"`
	Path         string `json:"path" binding:"required"`
	Password     string `json:"password"`
	IsPublic     bool   `json:"is_public"`
	ExpiresHours int    `json:"expires_hours"`
	ExpiresDays  int    `json:"expires_days"`
	MaxDownloads int    `json:"max_downloads"`
}

func newShareAccessCode(n int) (string, error) {
	const chars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	if n <= 0 {
		n = 4
	}
	out := make([]byte, n)
	max := big.NewInt(int64(len(chars)))
	for i := range out {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = chars[idx.Int64()]
	}
	return string(out), nil
}

type shareAccessReq struct {
	Password string `json:"password"`
}

func formatShareExpires(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func sharePasswordFromQuery(c *gin.Context) string {
	pwd := c.Query("pwd")
	if pwd == "" {
		pwd = c.Query("password")
	}
	return normalizeSharePassword(pwd)
}

func normalizeSharePassword(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.IndexAny(raw, " \t\r\n"); i >= 0 {
		raw = raw[:i]
	}
	const chars = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		if strings.ContainsRune(chars, r) {
			b.WriteRune(r)
			if b.Len() >= 4 {
				break
			}
		}
	}
	return b.String()
}

func (h *ShareHandler) shareSharerFields(userID uint) gin.H {
	out := gin.H{
		"sharer_name":       "用户",
		"sharer_avatar_url": "",
	}
	if userID == 0 {
		return out
	}
	var u models.User
	if err := h.DB.Select("username", "real_name", "avatar_url").First(&u, userID).Error; err != nil {
		return out
	}
	name := u.Username
	if u.RealName != nil {
		if v := strings.TrimSpace(*u.RealName); v != "" {
			name = v
		}
	}
	out["sharer_name"] = name
	if u.AvatarURL != nil {
		out["sharer_avatar_url"] = strings.TrimSpace(*u.AvatarURL)
	}
	return out
}

func (h *ShareHandler) mergeSharer(out gin.H, userID uint) gin.H {
	for k, v := range h.shareSharerFields(userID) {
		out[k] = v
	}
	return out
}

func newShareToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (h *ShareHandler) Create(c *gin.Context) {
	var req shareCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	sid, err := strconv.ParseUint(req.StorageID, 10, 64)
	if err != nil {
		response.BizFail(c, "storage_id 无效", 400)
		return
	}
	path := storage.NormalizeVirtual(req.Path)
	user := middleware.CurrentUser(c)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), path, services.PermShare) {
		response.BizFail(c, "无权分享该资源", 403)
		return
	}
	token, err := newShareToken()
	if err != nil {
		response.BizFail(c, "生成链接失败", 500)
		return
	}
	item := models.ShareLink{
		Token:     token,
		StorageID: uint(sid),
		Path:      path,
		CreatedBy: user.ID,
	}
	plainPwd := strings.TrimSpace(req.Password)
	if req.IsPublic {
		plainPwd = ""
	} else if plainPwd == "" {
		var err error
		plainPwd, err = newShareAccessCode(4)
		if err != nil {
			response.BizFail(c, "生成提取码失败", 500)
			return
		}
	} else {
		plainPwd = strings.ToUpper(plainPwd)
	}
	if plainPwd != "" {
		hash, err := security.HashPassword(plainPwd)
		if err != nil {
			response.BizFail(c, "密码处理失败", 500)
			return
		}
		item.PasswordHash = hash
	}
	expHours := req.ExpiresHours
	if expHours <= 0 && req.ExpiresDays > 0 {
		expHours = req.ExpiresDays * 24
	}
	if expHours > 0 {
		t := time.Now().Add(time.Duration(expHours) * time.Hour)
		item.ExpiresAt = &t
	}
	if req.MaxDownloads > 0 {
		item.MaxDownloads = req.MaxDownloads
	}
	if err := h.DB.Create(&item).Error; err != nil {
		response.BizFail(c, "创建失败", 500)
		return
	}
	services.LogAction(h.DB, c, "share", "ok", "share.create", &user, path)
	out := gin.H{
		"token":      token,
		"url":        "/s/" + token,
		"is_public":  plainPwd == "",
		"need_password": plainPwd != "",
	}
	if plainPwd != "" {
		out["password"] = plainPwd
	}
	if item.ExpiresAt != nil {
		out["expires_at"] = item.ExpiresAt.UTC().Format(time.RFC3339)
	}
	response.OK(c, out, "已创建")
}

func (h *ShareHandler) loadShare(token string) (*models.ShareLink, error) {
	var item models.ShareLink
	if err := h.DB.Where("token = ?", token).First(&item).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, gorm.ErrRecordNotFound
		}
		return nil, err
	}
	if item.ExpiresAt != nil && time.Now().After(*item.ExpiresAt) {
		return nil, errors.New("链接已过期")
	}
	if item.MaxDownloads > 0 && item.DownloadCount >= item.MaxDownloads {
		return nil, errors.New("下载次数已达上限")
	}
	return &item, nil
}

func (h *ShareHandler) PublicGet(c *gin.Context) {
	item, ok := h.authorizePublicShare(c)
	if !ok {
		return
	}
	if item == nil {
		return
	}
	st, driver, ok := h.openShareDriver(c, item)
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
	rel, _ := storage.RelVirtual(shareRoot, target)
	shareName := storage.BaseName(shareRoot)
	if shareName == "/" || shareName == "." {
		shareName = st.Name
	}
	out := gin.H{
		"token":         item.Token,
		"name":          fi.Name,
		"path":          fi.Path,
		"rel_path":      rel,
		"share_name":    shareName,
		"size":          fi.Size,
		"is_dir":        fi.IsDir,
		"modified":      storage.FormatModified(fi.Modified),
		"mime_type":     fi.MimeType,
		"storage_name":  st.Name,
		"need_password": false,
		"expires_at":    formatShareExpires(item.ExpiresAt),
	}
	if fi.IsDir {
		children, listErr := driver.List(target)
		if listErr != nil {
			response.BizFail(c, "读取目录失败", 500)
			return
		}
		rows := make([]gin.H, 0, len(children))
		for _, child := range children {
			rows = append(rows, shareChildPayload(shareRoot, child))
		}
		out["children"] = rows
	}
	response.OK(c, h.mergeSharer(out, item.CreatedBy), "")
}

func (h *ShareHandler) PublicDownload(c *gin.Context) {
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
	if fi.IsDir {
		response.BizFail(c, "目录请使用打包下载", 400)
		return
	}
	streamFile(c, driver, target, true)
	h.DB.Model(item).Update("download_count", item.DownloadCount+1)
}
