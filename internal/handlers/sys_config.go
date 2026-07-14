package handlers

import (
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type SysConfigHandler struct{ DB *gorm.DB }

type sysConfigCreateReq struct {
	Category string `json:"category" binding:"required"`
	Code     string `json:"code" binding:"required"`
	Value    string `json:"value"`
	Status   string `json:"status"`
	Version  string `json:"version"`
}

type sysConfigUpdateReq struct {
	Value   *string `json:"value"`
	Status  *string `json:"status"`
	Version *string `json:"version"`
}

func configOut(c models.SysConfig) gin.H {
	return gin.H{
		"id": c.ID, "category": c.Category, "code": c.Code, "value": c.Value,
		"status": c.Status, "version": c.Version, "updated_by": c.UpdatedBy, "updated_at": c.UpdatedAt,
	}
}

func (h *SysConfigHandler) List(c *gin.Context) {
	page, pageSize := services.ParsePagination(c, h.DB)
	q := h.DB.Model(&models.SysConfig{})
	if kw := c.Query("keyword"); kw != "" {
		like := "%" + kw + "%"
		q = q.Where("category LIKE ? OR code LIKE ? OR value LIKE ?", like, like, like)
	}
	if cat := c.Query("category"); cat != "" {
		q = q.Where("category = ?", cat)
	}
	var total int64
	q.Count(&total)
	var items []models.SysConfig
	q.Order("id desc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, item := range items {
		out = append(out, configOut(item))
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}

func (h *SysConfigHandler) GetPublicValue(c *gin.Context) {
	category := c.Query("category")
	code := c.Query("code")
	if category == "system" {
		if code != services.ConfigCodePageSize {
			response.BizFail(c, "无权限读取该配置", 403)
			return
		}
		response.OK(c, gin.H{
			"category": category,
			"code":     code,
			"value":    strconv.Itoa(services.PageSizeFromDB(h.DB)),
		}, "")
		return
	}
	// 白名单：与 lab_system 一致，可扩展
	if category != "site" && category != "inspection" {
		response.BizFail(c, "无权限读取该配置", 403)
		return
	}
	var cfg models.SysConfig
	if err := h.DB.Where("category = ? AND code = ? AND status = ?", category, code, "active").First(&cfg).Error; err != nil {
		response.BizFail(c, "配置不存在", 404)
		return
	}
	items := []string{}
	for _, p := range strings.Split(cfg.Value, ",") {
		if s := strings.TrimSpace(p); s != "" {
			items = append(items, s)
		}
	}
	response.OK(c, gin.H{"category": category, "code": code, "items": items}, "")
}

func (h *SysConfigHandler) Create(c *gin.Context) {
	var req sysConfigCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	status := req.Status
	if status == "" {
		status = "active"
	}
	me := middleware.CurrentUser(c)
	uid := me.ID
	row := models.SysConfig{Category: req.Category, Code: req.Code, Value: req.Value, Status: status, Version: req.Version, UpdatedBy: &uid}
	if err := h.DB.Create(&row).Error; err != nil {
		response.BizFail(c, "配置已存在", 400)
		return
	}
	services.LogAction(h.DB, c, "audit", "success", "sys_config.create", &me, req.Category+"."+req.Code)
	response.OK(c, configOut(row), "创建成功")
}

func (h *SysConfigHandler) Update(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("cid"))
	var row models.SysConfig
	if err := h.DB.First(&row, id).Error; err != nil {
		response.BizFail(c, "配置不存在", 404)
		return
	}
	var req sysConfigUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	updates := map[string]interface{}{}
	if req.Value != nil {
		updates["value"] = *req.Value
	}
	if req.Status != nil {
		updates["status"] = *req.Status
	}
	if req.Version != nil {
		updates["version"] = *req.Version
	}
	me := middleware.CurrentUser(c)
	updates["updated_by"] = me.ID
	h.DB.Model(&row).Updates(updates)
	h.DB.First(&row, id)
	services.LogAction(h.DB, c, "audit", "success", "sys_config.update", &me, row.Category+"."+row.Code)
	response.OK(c, configOut(row), "更新成功")
}

func (h *SysConfigHandler) Delete(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("cid"))
	var row models.SysConfig
	if err := h.DB.First(&row, id).Error; err != nil {
		response.BizFail(c, "配置不存在", 404)
		return
	}
	h.DB.Delete(&row)
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "success", "sys_config.delete", &me, row.Category+"."+row.Code)
	response.OK(c, nil, "已删除")
}
