package handlers

import (
	"errors"
	"strconv"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type StorageHandler struct {
	DB      *gorm.DB
	Manager *storage.Manager
	Perm    *services.PermissionService
}

type storageCreateReq struct {
	Name      string                 `json:"name" binding:"required"`
	Driver    string                 `json:"driver" binding:"required"`
	RootPath  string                 `json:"root_path"`
	Config    map[string]interface{} `json:"config"`
	Enabled   *bool                  `json:"enabled"`
	SortOrder *int                   `json:"sort_order"`
	Remark    string                 `json:"remark"`
}

type storageUpdateReq struct {
	Name      *string                `json:"name"`
	Driver    *string                `json:"driver"`
	RootPath  *string                `json:"root_path"`
	Config    map[string]interface{} `json:"config"`
	Enabled   *bool                  `json:"enabled"`
	SortOrder *int                   `json:"sort_order"`
	Remark    *string                `json:"remark"`
}

func storageOut(s models.Storage, m *storage.Manager, includeConfig bool) gin.H {
	return storageOutForUser(s, m, includeConfig, nil)
}

func storageOutForUser(s models.Storage, m *storage.Manager, includeConfig bool, mount *services.MountView) gin.H {
	out := gin.H{
		"id":         strconv.FormatUint(uint64(s.ID), 10),
		"name":       s.Name,
		"driver":     s.Driver,
		"root_path":  s.RootPath,
		"enabled":    s.IsEnabled(),
		"sort_order": s.SortOrder,
		"remark":     s.Remark,
		"created_at": s.CreatedAt,
		"updated_at": s.UpdatedAt,
	}
	if mount != nil {
		out["access_root_path"] = mount.RootPath
	}
	if includeConfig {
		out["config"] = m.ParseDriverConfig(s.Driver, s.Config)
	}
	return out
}

func (h *StorageHandler) List(c *gin.Context) {
	user := middleware.CurrentUser(c)
	q := h.DB.Model(&models.Storage{})
	if !user.IsAdmin() {
		q = q.Where("enabled = ?", 1)
	}
	if !user.IsAdmin() {
		allowed := h.Perm.AccessibleStorageIDs(user)
		allowSet := map[uint]bool{}
		for _, id := range allowed {
			allowSet[id] = true
		}
		// 非管理员先过滤再分页
		var all []models.Storage
		q.Order("sort_order asc, id asc").Find(&all)
		filtered := make([]models.Storage, 0, len(all))
		for _, item := range all {
			if allowSet[item.ID] {
				filtered = append(filtered, item)
			}
		}
		page, pageSize := services.ParsePagination(c, h.DB)
		total := int64(len(filtered))
		start := (page - 1) * pageSize
		if start > len(filtered) {
			start = len(filtered)
		}
		end := start + pageSize
		if end > len(filtered) {
			end = len(filtered)
		}
		slice := filtered[start:end]
		out := make([]gin.H, 0, len(slice))
		for _, item := range slice {
			mount := h.Perm.MountForUser(user, item.ID)
			out = append(out, storageOutForUser(item, h.Manager, user.IsAdmin(), mount))
		}
		response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
		return
	}
	if c.Query("all") == "1" {
		var items []models.Storage
		q.Order("sort_order asc, id asc").Find(&items)
		out := make([]gin.H, 0, len(items))
		for _, item := range items {
			out = append(out, storageOut(item, h.Manager, true))
		}
		response.OK(c, services.PaginateResult(out, int64(len(items)), 1, len(items)), "")
		return
	}
	page, pageSize := services.ParsePagination(c, h.DB)
	var total int64
	q.Count(&total)
	var items []models.Storage
	q.Order("sort_order asc, id asc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, item := range items {
		out = append(out, storageOut(item, h.Manager, true))
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}

func (h *StorageHandler) Create(c *gin.Context) {
	var req storageCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if !storage.IsSupportedDriver(req.Driver) {
		response.BizFail(c, "不支持的存储驱动", 400)
		return
	}
	rootPath := req.RootPath
	if rootPath == "" {
		rootPath = "/"
	}
	configJSON, err := h.Manager.EncodeDriverConfig(req.Driver, req.Config)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	enabled := 1
	if req.Enabled != nil && !*req.Enabled {
		enabled = 0
	}
	sortOrder := 0
	if req.SortOrder != nil {
		sortOrder = *req.SortOrder
	}
	item := models.Storage{
		Name:      req.Name,
		Driver:    req.Driver,
		RootPath:  storage.NormalizeVirtual(rootPath),
		Config:    configJSON,
		Enabled:   enabled,
		SortOrder: sortOrder,
		Remark:    req.Remark,
	}
	if err := h.DB.Create(&item).Error; err != nil {
		response.BizFail(c, "创建失败", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "ok", "storage.create", &user, item.Name)
	response.OK(c, storageOut(item, h.Manager, true), "已创建")
}

func (h *StorageHandler) Update(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var item models.Storage
	if err := h.DB.First(&item, id).Error; err != nil {
		response.BizFail(c, "存储源不存在", 404)
		return
	}
	var req storageUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if req.Name != nil {
		item.Name = *req.Name
	}
	if req.Driver != nil {
		if !storage.IsSupportedDriver(*req.Driver) {
			response.BizFail(c, "不支持的存储驱动", 400)
			return
		}
		item.Driver = *req.Driver
	}
	if req.RootPath != nil {
		item.RootPath = storage.NormalizeVirtual(*req.RootPath)
	}
	if req.Remark != nil {
		item.Remark = *req.Remark
	}
	if req.SortOrder != nil {
		item.SortOrder = *req.SortOrder
	}
	if req.Enabled != nil {
		if *req.Enabled {
			item.Enabled = 1
		} else {
			item.Enabled = 0
		}
	}
	if req.Config != nil {
		var configJSON string
		var err error
		if services.IsCloudStorageDriver(item.Driver) {
			configJSON, err = services.MergeCloudStorageConfig(item.Driver, req.Config, item.Config)
		} else {
			configJSON, err = h.Manager.EncodeDriverConfig(item.Driver, req.Config)
		}
		if err != nil {
			response.BizFail(c, err.Error(), 400)
			return
		}
		item.Config = configJSON
	}
	if err := h.DB.Save(&item).Error; err != nil {
		response.BizFail(c, "保存失败", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "ok", "storage.update", &user, item.Name)
	response.OK(c, storageOut(item, h.Manager, true), "已保存")
}

func (h *StorageHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var item models.Storage
	if err := h.DB.First(&item, id).Error; err != nil {
		response.BizFail(c, "存储源不存在", 404)
		return
	}
	if err := h.DB.Delete(&item).Error; err != nil {
		response.BizFail(c, "删除失败", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "ok", "storage.delete", &user, item.Name)
	response.OK(c, nil, "已删除")
}

type storageTestReq struct {
	Driver string                 `json:"driver" binding:"required"`
	Config map[string]interface{} `json:"config"`
}

func (h *StorageHandler) testDriver(driver string, config map[string]interface{}) error {
	if !storage.IsSupportedDriver(driver) {
		return errors.New("不支持的存储驱动")
	}
	if services.IsCloudStorageDriver(driver) {
		configJSON, err := h.Manager.EncodeDriverConfig(driver, config)
		if err != nil {
			return err
		}
		summary := storage.ParseCloudStorageConfig(configJSON)
		connected, _ := summary["connected"].(bool)
		if !connected {
			return errors.New("云盘尚未授权，请先完成 OAuth 连接")
		}
		item := models.Storage{Driver: driver, Config: configJSON}
		drv, err := h.Manager.DriverFor(&item)
		if err != nil {
			return err
		}
		return drv.Test()
	}
	configJSON, err := h.Manager.EncodeDriverConfig(driver, config)
	if err != nil {
		return err
	}
	item := models.Storage{Driver: driver, Config: configJSON}
	drv, err := h.Manager.DriverFor(&item)
	if err != nil {
		return err
	}
	return drv.Test()
}

func (h *StorageHandler) TestConfig(c *gin.Context) {
	var req storageTestReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if err := h.testDriver(req.Driver, req.Config); err != nil {
		response.BizFail(c, "连接失败: "+err.Error(), 400)
		return
	}
	response.OK(c, gin.H{"ok": true}, "连接正常")
}

func (h *StorageHandler) Test(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	item, err := h.Manager.GetStorage(uint(id))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			response.BizFail(c, "存储源不存在", 404)
			return
		}
		response.BizFail(c, "读取失败", 500)
		return
	}
	if err := h.testDriver(item.Driver, h.Manager.ParseDriverConfig(item.Driver, item.Config)); err != nil {
		response.BizFail(c, "连接失败: "+err.Error(), 400)
		return
	}
	response.OK(c, gin.H{"ok": true}, "连接正常")
}

func (h *StorageHandler) CloudInfo(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	user := middleware.CurrentUser(c)
	if !h.Perm.Can(user, uint(id), "/", services.PermList) {
		response.BizFail(c, "无权访问该存储源", 403)
		return
	}
	item, err := h.Manager.GetStorage(uint(id))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			response.BizFail(c, "存储源不存在", 404)
			return
		}
		response.BizFail(c, "读取失败", 500)
		return
	}
	if !user.IsAdmin() && !item.IsEnabled() {
		response.BizFail(c, "存储源不存在", 404)
		return
	}
	driver, err := h.Manager.DriverFor(item)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	ca, ok := storage.AsCloudAccountDriver(driver)
	if !ok {
		response.BizFail(c, "当前存储源不支持云盘账号信息", 400)
		return
	}
	info, err := ca.CloudAccountInfo()
	if err != nil {
		response.BizFail(c, err.Error(), 500)
		return
	}
	response.OK(c, info, "")
}
