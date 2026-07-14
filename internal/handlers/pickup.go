package handlers

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const pickupCodeChars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

type pickupCreateReq struct {
	StorageID      string `json:"storage_id" binding:"required"`
	Path           string `json:"path" binding:"required"`
	ExpiresMinutes int    `json:"expires_minutes"`
}

func newPickupCode(n int) (string, error) {
	if n <= 0 {
		n = 5
	}
	out := make([]byte, n)
	max := big.NewInt(int64(len(pickupCodeChars)))
	for i := range out {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = pickupCodeChars[idx.Int64()]
	}
	return string(out), nil
}

func normalizePickupCode(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}

func (h *ShareHandler) createPublicShareForPickup(userID, storageID uint, path string, expiresAt time.Time) (string, error) {
	token, err := newShareToken()
	if err != nil {
		return "", err
	}
	exp := expiresAt
	item := models.ShareLink{
		Token:     token,
		StorageID: storageID,
		Path:      path,
		CreatedBy: userID,
		ExpiresAt: &exp,
	}
	if err := h.DB.Create(&item).Error; err != nil {
		return "", err
	}
	return token, nil
}

func pickupPayload(item models.PickupCode) gin.H {
	return gin.H{
		"code":         item.Code,
		"share_token":  item.ShareToken,
		"expires_at":   item.ExpiresAt.UTC().Format(time.RFC3339),
		"expires_in":   int(time.Until(item.ExpiresAt).Seconds()),
		"pickup_url":   "/pickup",
	}
}

func (h *ShareHandler) GetActivePickup(c *gin.Context) {
	sid, err := strconv.ParseUint(c.Query("storage_id"), 10, 64)
	if err != nil || sid == 0 {
		response.BizFail(c, "storage_id 无效", 400)
		return
	}
	path := storage.NormalizeVirtual(c.Query("path"))
	if path == "" {
		response.BizFail(c, "path 不能为空", 400)
		return
	}
	user := middleware.CurrentUser(c)
	if !middleware.CanPath(c, h.Perm, user, uint(sid), path, services.PermShare) {
		response.BizFail(c, "无权查看该资源", 403)
		return
	}
	var item models.PickupCode
	now := time.Now()
	err = h.DB.Where(
		"storage_id = ? AND path = ? AND created_by = ? AND expires_at > ?",
		uint(sid), path, user.ID, now,
	).Order("created_at DESC").First(&item).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			response.OK(c, gin.H{"active": false}, "")
			return
		}
		response.BizFail(c, "查询失败", 500)
		return
	}
	if err := h.ensurePickupShareToken(&item); err != nil {
		response.BizFail(c, "查询失败", 500)
		return
	}
	response.OK(c, gin.H{
		"active":      true,
		"code":        item.Code,
		"share_token": item.ShareToken,
		"expires_at":  item.ExpiresAt.UTC().Format(time.RFC3339),
		"expires_in":  int(time.Until(item.ExpiresAt).Seconds()),
		"pickup_url":  "/pickup",
	}, "")
}

func (h *ShareHandler) CreatePickup(c *gin.Context) {
	var req pickupCreateReq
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
	minutes := req.ExpiresMinutes
	if minutes <= 0 {
		minutes = 5
	}
	expiresAt := time.Now().Add(time.Duration(minutes) * time.Minute)
	shareToken, err := h.createPublicShareForPickup(user.ID, uint(sid), path, expiresAt)
	if err != nil {
		response.BizFail(c, "创建分享失败", 500)
		return
	}
	code, err := newPickupCode(5)
	if err != nil {
		response.BizFail(c, "生成取件码失败", 500)
		return
	}
	item := models.PickupCode{
		Code:       code,
		ShareToken: shareToken,
		StorageID:  uint(sid),
		Path:       path,
		ExpiresAt:  expiresAt,
		CreatedBy:  user.ID,
	}
	if err := h.DB.Create(&item).Error; err != nil {
		response.BizFail(c, "创建失败", 500)
		return
	}
	services.LogAction(h.DB, c, "share", "ok", "pickup.create", &user, path)
	response.OK(c, pickupPayload(item), "已生成取件码")
}

func (h *ShareHandler) ensurePickupShareToken(item *models.PickupCode) error {
	if strings.TrimSpace(item.ShareToken) != "" {
		return nil
	}
	var share models.ShareLink
	err := h.DB.Where(
		"storage_id = ? AND path = ? AND created_by = ?",
		item.StorageID, item.Path, item.CreatedBy,
	).Order("created_at DESC").First(&share).Error
	if err == nil && strings.TrimSpace(share.Token) != "" {
		item.ShareToken = share.Token
		return h.DB.Model(item).Update("share_token", share.Token).Error
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	token, err := h.createPublicShareForPickup(item.CreatedBy, item.StorageID, item.Path, item.ExpiresAt)
	if err != nil {
		return err
	}
	item.ShareToken = token
	return h.DB.Model(item).Update("share_token", token).Error
}

func (h *ShareHandler) loadPickup(code string) (*models.PickupCode, error) {
	code = normalizePickupCode(code)
	if code == "" {
		return nil, errors.New("invalid code")
	}
	var item models.PickupCode
	if err := h.DB.Where("code = ?", code).First(&item).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, gorm.ErrRecordNotFound
		}
		return nil, err
	}
	if time.Now().After(item.ExpiresAt) {
		return nil, errors.New("取件码已过期")
	}
	if err := h.ensurePickupShareToken(&item); err != nil {
		return nil, err
	}
	return &item, nil
}

func (h *ShareHandler) PublicPickupGet(c *gin.Context) {
	code := c.Param("code")
	item, err := h.loadPickup(code)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			response.BizFail(c, "取件码不存在", 404)
			return
		}
		response.BizFail(c, err.Error(), 404)
		return
	}
	st, err := h.Manager.GetStorage(item.StorageID)
	if err != nil {
		response.BizFail(c, "存储源不存在", 404)
		return
	}
	driver, err := h.Manager.DriverFor(st)
	if err != nil {
		response.BizFail(c, "读取失败", 500)
		return
	}
	parent := storage.ParentVirtual(item.Path)
	items, err := driver.List(parent)
	if err != nil {
		response.BizFail(c, "文件不存在", 404)
		return
	}
	for _, fi := range items {
		if fi.Path == item.Path {
			response.OK(c, gin.H{
				"code":         item.Code,
				"share_token":  item.ShareToken,
				"name":         fi.Name,
				"path":         fi.Path,
				"size":         fi.Size,
				"is_dir":       fi.IsDir,
				"modified":     storage.FormatModified(fi.Modified),
				"mime_type":    fi.MimeType,
				"storage_name": st.Name,
				"expires_at":   item.ExpiresAt.UTC().Format(time.RFC3339),
			}, "")
			return
		}
	}
	response.BizFail(c, "文件不存在", 404)
}

func (h *ShareHandler) PublicPickupDownload(c *gin.Context) {
	code := c.Param("code")
	item, err := h.loadPickup(code)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			response.BizFail(c, "取件码不存在", 404)
			return
		}
		response.BizFail(c, err.Error(), 404)
		return
	}
	st, err := h.Manager.GetStorage(item.StorageID)
	if err != nil {
		response.BizFail(c, "存储源不存在", 404)
		return
	}
	driver, err := h.Manager.DriverFor(st)
	if err != nil {
		response.BizFail(c, "读取失败", 500)
		return
	}
	streamFile(c, driver, item.Path, true)
	h.DB.Model(item).Update("download_count", item.DownloadCount+1)
}
