package handlers

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type PermissionHandler struct {
	DB   *gorm.DB
	Perm *services.PermissionService
}

type mountPutReq struct {
	StorageID     string `json:"storage_id" binding:"required"`
	PrincipalType string `json:"principal_type" binding:"required"`
	PrincipalID   uint   `json:"principal_id" binding:"required"`
	RootPath      string `json:"root_path"`
	PermMask      int    `json:"perm_mask"`
}

type aclPutReq struct {
	StorageID     string `json:"storage_id" binding:"required"`
	Path          string `json:"path" binding:"required"`
	IsDir         *bool  `json:"is_dir"`
	PrincipalType string `json:"principal_type" binding:"required"`
	PrincipalID   uint   `json:"principal_id" binding:"required"`
	PermAllow     int    `json:"perm_allow"`
	PermDeny      int    `json:"perm_deny"`
	Inherit       *bool  `json:"inherit"`
}

func (h *PermissionHandler) Effective(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	sid, err := strconv.ParseUint(storageID, 10, 64)
	if err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	mask := h.Perm.EffectiveMask(user, uint(sid), path)
	response.OK(c, gin.H{
		"storage_id": storageID,
		"path":       path,
		"perm_mask":  mask,
		"perm_names": services.PermNames(mask),
	}, "")
}

func (h *PermissionHandler) Presets(c *gin.Context) {
	response.OK(c, services.PermissionPresets(), "")
}

func (h *PermissionHandler) ListMounts(c *gin.Context) {
	q := h.DB.Model(&models.StorageMount{})
	if pt := c.Query("principal_type"); pt != "" {
		q = q.Where("principal_type = ?", pt)
	}
	if pid := c.Query("principal_id"); pid != "" {
		q = q.Where("principal_id = ?", pid)
	}
	if sid := c.Query("storage_id"); sid != "" {
		q = q.Where("storage_id = ?", sid)
	}
	if c.Query("all") == "1" {
		var items []models.StorageMount
		q.Order("id asc").Find(&items)
		out := make([]gin.H, 0, len(items))
		for _, m := range items {
			out = append(out, gin.H{
				"id":             strconv.FormatUint(uint64(m.ID), 10),
				"storage_id":     strconv.FormatUint(uint64(m.StorageID), 10),
				"principal_type": m.PrincipalType,
				"principal_id":   strconv.FormatUint(uint64(m.PrincipalID), 10),
				"root_path":      m.RootPath,
				"perm_mask":      m.PermMask,
				"perm_names":     services.PermNames(m.PermMask),
			})
		}
		response.OK(c, services.PaginateResult(out, int64(len(items)), 1, len(items)), "")
		return
	}
	page, pageSize := services.ParsePagination(c, h.DB)
	var total int64
	q.Count(&total)
	var items []models.StorageMount
	q.Order("id asc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, m := range items {
		out = append(out, gin.H{
			"id":             strconv.FormatUint(uint64(m.ID), 10),
			"storage_id":     strconv.FormatUint(uint64(m.StorageID), 10),
			"principal_type": m.PrincipalType,
			"principal_id":   strconv.FormatUint(uint64(m.PrincipalID), 10),
			"root_path":      m.RootPath,
			"perm_mask":      m.PermMask,
			"perm_names":     services.PermNames(m.PermMask),
		})
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}

func (h *PermissionHandler) PutMount(c *gin.Context) {
	var req mountPutReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	sid, err := strconv.ParseUint(req.StorageID, 10, 64)
	if err != nil {
		response.BizFail(c, "storage_id 无效", 400)
		return
	}
	root := storage.NormalizeVirtual(req.RootPath)
	if root == "" {
		root = "/"
	}
	mask := req.PermMask
	if mask == 0 {
		mask = services.PermEditor
	}
	var item models.StorageMount
	isCreate := false
	err = h.DB.Where("storage_id = ? AND principal_type = ? AND principal_id = ?",
		sid, req.PrincipalType, req.PrincipalID).First(&item).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		isCreate = true
		item = models.StorageMount{
			StorageID:     uint(sid),
			PrincipalType: req.PrincipalType,
			PrincipalID:   req.PrincipalID,
			RootPath:      root,
			PermMask:      mask,
		}
		if err := h.DB.Create(&item).Error; err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	} else {
		item.RootPath = root
		item.PermMask = mask
		h.DB.Save(&item)
	}
	me := middleware.CurrentUser(c)
	action := "permission.mount.update"
	if isCreate {
		action = "permission.mount.create"
	}
	remark := fmt.Sprintf("storage=%d %s:%d path=%s mask=%d",
		sid, req.PrincipalType, req.PrincipalID, root, mask)
	services.LogAction(h.DB, c, "audit", "success", action, &me, remark)
	response.OK(c, gin.H{"id": strconv.FormatUint(uint64(item.ID), 10)}, "已保存")
}

func (h *PermissionHandler) DeleteMount(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var item models.StorageMount
	if err := h.DB.First(&item, id).Error; err != nil {
		response.BizFail(c, "记录不存在", 404)
		return
	}
	h.DB.Delete(&item)
	me := middleware.CurrentUser(c)
	remark := fmt.Sprintf("storage=%d %s:%d path=%s mask=%d",
		item.StorageID, item.PrincipalType, item.PrincipalID, item.RootPath, item.PermMask)
	services.LogAction(h.DB, c, "audit", "success", "permission.mount.delete", &me, remark)
	response.OK(c, nil, "已删除")
}

func (h *PermissionHandler) principalName(principalType string, principalID uint) string {
	if principalType == "user" {
		var u models.User
		if h.DB.Select("username, real_name").First(&u, principalID).Error == nil {
			if u.RealName != nil && *u.RealName != "" {
				return *u.RealName
			}
			return u.Username
		}
	}
	if principalType == "department" {
		var d models.Department
		if h.DB.Select("name").First(&d, principalID).Error == nil {
			return d.Name
		}
	}
	return strconv.FormatUint(uint64(principalID), 10)
}

func (h *PermissionHandler) checkACLAccess(c *gin.Context, storageID uint, path string) bool {
	user := middleware.CurrentUser(c)
	if !user.IsAdmin() {
		response.BizFail(c, "仅管理员可配置权限", 403)
		return false
	}
	return true
}

func (h *PermissionHandler) ListACL(c *gin.Context) {
	user := middleware.CurrentUser(c)
	if !user.IsAdmin() {
		response.BizFail(c, "仅管理员可查看权限", 403)
		return
	}
	storageID := c.Query("storage_id")
	path := storage.NormalizeVirtual(c.Query("path"))
	q := h.DB.Model(&models.PathACLEntry{})
	if storageID != "" {
		q = q.Where("storage_id = ?", storageID)
	}
	if path != "" {
		q = q.Where("path = ?", path)
	}
	page, pageSize := services.ParsePagination(c, h.DB)
	var total int64
	q.Count(&total)
	var items []models.PathACLEntry
	q.Order("id asc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, e := range items {
		out = append(out, gin.H{
			"id":               strconv.FormatUint(uint64(e.ID), 10),
			"storage_id":       strconv.FormatUint(uint64(e.StorageID), 10),
			"path":             e.Path,
			"is_dir":           e.IsDir != 0,
			"principal_type":   e.PrincipalType,
			"principal_id":     strconv.FormatUint(uint64(e.PrincipalID), 10),
			"principal_name":   h.principalName(e.PrincipalType, e.PrincipalID),
			"perm_allow":       e.PermAllow,
			"perm_deny":        e.PermDeny,
			"inherit":          e.Inherit != 0,
			"perm_allow_names": services.PermNames(e.PermAllow),
			"perm_deny_names":  services.PermNames(e.PermDeny),
		})
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}

func (h *PermissionHandler) PutACL(c *gin.Context) {
	var req aclPutReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	sid, err := strconv.ParseUint(req.StorageID, 10, 64)
	if err != nil {
		response.BizFail(c, "storage_id 无效", 400)
		return
	}
	normPath := storage.NormalizeVirtual(req.Path)
	if !h.checkACLAccess(c, uint(sid), normPath) {
		return
	}
	isDir := 1
	if req.IsDir != nil && !*req.IsDir {
		isDir = 0
	}
	inherit := 1
	if req.Inherit != nil && !*req.Inherit {
		inherit = 0
	}
	var item models.PathACLEntry
	isCreate := false
	err = h.DB.Where("storage_id = ? AND path = ? AND principal_type = ? AND principal_id = ?",
		sid, normPath, req.PrincipalType, req.PrincipalID).First(&item).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		isCreate = true
		item = models.PathACLEntry{
			StorageID:     uint(sid),
			Path:          normPath,
			IsDir:         isDir,
			PrincipalType: req.PrincipalType,
			PrincipalID:   req.PrincipalID,
			PermAllow:     req.PermAllow,
			PermDeny:      req.PermDeny,
			Inherit:       inherit,
		}
		if err := h.DB.Create(&item).Error; err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	} else if err != nil {
		response.BizFail(c, "保存失败", 500)
		return
	} else {
		item.IsDir = isDir
		item.PermAllow = req.PermAllow
		item.PermDeny = req.PermDeny
		item.Inherit = inherit
		if err := h.DB.Save(&item).Error; err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	}
	me := middleware.CurrentUser(c)
	action := "permission.acl.update"
	if isCreate {
		action = "permission.acl.create"
	}
	remark := fmt.Sprintf("storage=%d path=%s %s:%d allow=%d deny=%d inherit=%d",
		sid, normPath, req.PrincipalType, req.PrincipalID, req.PermAllow, req.PermDeny, inherit)
	services.LogAction(h.DB, c, "audit", "success", action, &me, remark)
	response.OK(c, gin.H{"id": strconv.FormatUint(uint64(item.ID), 10)}, "已保存")
}

func (h *PermissionHandler) DeleteACL(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var item models.PathACLEntry
	if err := h.DB.First(&item, id).Error; err != nil {
		response.BizFail(c, "记录不存在", 404)
		return
	}
	if !h.checkACLAccess(c, item.StorageID, item.Path) {
		return
	}
	h.DB.Delete(&item)
	me := middleware.CurrentUser(c)
	remark := fmt.Sprintf("storage=%d path=%s %s:%d allow=%d deny=%d",
		item.StorageID, item.Path, item.PrincipalType, item.PrincipalID, item.PermAllow, item.PermDeny)
	services.LogAction(h.DB, c, "audit", "success", "permission.acl.delete", &me, remark)
	response.OK(c, nil, "已删除")
}
