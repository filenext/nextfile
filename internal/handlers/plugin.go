package handlers

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type PluginHandler struct {
	DB *gorm.DB
}

type pluginCreateReq struct {
	PluginID   string                 `json:"plugin_id" binding:"required"`
	Name       string                 `json:"name" binding:"required"`
	Type       string                 `json:"type"`
	BaseURL    string                 `json:"base_url"`
	WebhookURL string                 `json:"webhook_url"`
	Hooks      []string               `json:"hooks"`
	Enabled    *bool                  `json:"enabled"`
	Config     map[string]interface{} `json:"config"`
}

type pluginUpdateReq struct {
	Name       *string                `json:"name"`
	Type       *string                `json:"type"`
	BaseURL    *string                `json:"base_url"`
	WebhookURL *string                `json:"webhook_url"`
	Hooks      []string               `json:"hooks"`
	Enabled    *bool                  `json:"enabled"`
	Config     map[string]interface{} `json:"config"`
}

func pluginOut(p models.Plugin) gin.H {
	var hooks []string
	if p.Hooks != "" {
		_ = json.Unmarshal([]byte(p.Hooks), &hooks)
	}
	return gin.H{
		"id":          strconv.FormatUint(uint64(p.ID), 10),
		"plugin_id":   p.PluginID,
		"name":        p.Name,
		"type":        p.Type,
		"base_url":    p.BaseURL,
		"webhook_url": p.WebhookURL,
		"hooks":       hooks,
		"enabled":     p.IsEnabled(),
	}
}

func (h *PluginHandler) List(c *gin.Context) {
	user := middleware.CurrentUser(c)
	q := h.DB.Model(&models.Plugin{})
	if !user.IsAdmin() {
		q = q.Where("enabled = ?", 1)
	}
	if c.Query("all") == "1" {
		var items []models.Plugin
		q.Order("id asc").Find(&items)
		out := make([]gin.H, 0, len(items))
		for _, p := range items {
			out = append(out, pluginOut(p))
		}
		response.OK(c, services.PaginateResult(out, int64(len(items)), 1, len(items)), "")
		return
	}
	page, pageSize := services.ParsePagination(c, h.DB)
	var total int64
	q.Count(&total)
	var items []models.Plugin
	q.Order("id asc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, p := range items {
		out = append(out, pluginOut(p))
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}

func (h *PluginHandler) Create(c *gin.Context) {
	var req pluginCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	hooksJSON, _ := json.Marshal(req.Hooks)
	cfgJSON, _ := json.Marshal(req.Config)
	enabled := 1
	if req.Enabled != nil && !*req.Enabled {
		enabled = 0
	}
	ptype := req.Type
	if ptype == "" {
		ptype = "ai"
	}
	item := models.Plugin{
		PluginID:   req.PluginID,
		Name:       req.Name,
		Type:       ptype,
		BaseURL:    req.BaseURL,
		WebhookURL: req.WebhookURL,
		Hooks:      string(hooksJSON),
		Enabled:    enabled,
		Config:     string(cfgJSON),
	}
	var existing models.Plugin
	if err := h.DB.Where("plugin_id = ?", req.PluginID).First(&existing).Error; err == nil {
		existing.Name = item.Name
		existing.Type = item.Type
		existing.BaseURL = item.BaseURL
		existing.WebhookURL = item.WebhookURL
		existing.Hooks = item.Hooks
		existing.Enabled = item.Enabled
		existing.Config = item.Config
		h.DB.Save(&existing)
		response.OK(c, pluginOut(existing), "已更新")
		return
	}
	if err := h.DB.Create(&item).Error; err != nil {
		response.BizFail(c, "注册失败", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "plugin", "ok", "plugin.register", &user, item.Name)
	response.OK(c, pluginOut(item), "已注册")
}

func (h *PluginHandler) Update(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var p models.Plugin
	if err := h.DB.First(&p, id).Error; err != nil {
		response.BizFail(c, "插件不存在", 404)
		return
	}
	var req pluginUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if req.Name != nil {
		p.Name = strings.TrimSpace(*req.Name)
	}
	if req.Type != nil {
		ptype := strings.TrimSpace(*req.Type)
		if ptype == "" {
			ptype = "ai"
		}
		p.Type = ptype
	}
	if req.BaseURL != nil {
		p.BaseURL = strings.TrimSpace(*req.BaseURL)
	}
	if req.WebhookURL != nil {
		p.WebhookURL = strings.TrimSpace(*req.WebhookURL)
	}
	if req.Hooks != nil {
		hooksJSON, _ := json.Marshal(req.Hooks)
		p.Hooks = string(hooksJSON)
	}
	if req.Enabled != nil {
		if *req.Enabled {
			p.Enabled = 1
		} else {
			p.Enabled = 0
		}
	}
	if req.Config != nil {
		cfgJSON, _ := json.Marshal(req.Config)
		p.Config = string(cfgJSON)
	}
	if err := h.DB.Save(&p).Error; err != nil {
		response.BizFail(c, "保存失败", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "plugin", "ok", "plugin.update", &user, p.Name)
	response.OK(c, pluginOut(p), "已保存")
}

func (h *PluginHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var p models.Plugin
	if err := h.DB.First(&p, id).Error; err != nil {
		response.BizFail(c, "插件不存在", 404)
		return
	}
	h.DB.Delete(&p)
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "ok", "plugin.delete", &user, p.Name)
	response.OK(c, nil, "已删除")
}

func (h *PluginHandler) Health(c *gin.Context) {
	id := c.Param("id")
	var p models.Plugin
	if err := h.DB.Where("plugin_id = ?", id).First(&p).Error; err != nil {
		response.BizFail(c, "插件不存在", 404)
		return
	}
	response.OK(c, gin.H{"ok": true, "plugin_id": p.PluginID}, "正常")
}
