package handlers

import (
	"errors"
	"strings"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var brandingKeys = []string{
	"site_name", "tagline", "primary_color", "logo_url", "favicon_url", "logo_text", "login_description",
	"footer_powered_by_name", "footer_icp", "share_ad_image_url", "share_ad_url", "pickup_enabled",
}

var defaultBranding = map[string]string{
	"site_name":              "NextFile",
	"tagline":                "统一文件管理 · 智能体",
	"primary_color":          "#2563eb",
	"logo_url":               "",
	"favicon_url":            "",
	"logo_text":              "",
	"login_description":      "安全、简洁的多存储源文件管理，内置 AI 对话与智能体扩展。支持本地存储，可扩展 S3 / FTP / SFTP。",
	"footer_powered_by_name": "NextFile",
	"footer_icp":             "",
	"share_ad_image_url":     "",
	"share_ad_url":           "",
	"pickup_enabled":         "true",
}

type SiteHandler struct{ DB *gorm.DB }

func (h *SiteHandler) GetBranding(c *gin.Context) {
	out := make(map[string]string, len(defaultBranding))
	for k, v := range defaultBranding {
		out[k] = v
	}
	var items []models.SysConfig
	h.DB.Where("category = ? AND status = ?", "site", "active").Find(&items)
	for _, item := range items {
		out[item.Code] = item.Value
	}
	response.OK(c, out, "")
}

func (h *SiteHandler) UpdateBranding(c *gin.Context) {
	var req map[string]string
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	allowed := map[string]bool{}
	for _, k := range brandingKeys {
		allowed[k] = true
	}
	me := middleware.CurrentUser(c)
	for code, value := range req {
		if !allowed[code] {
			continue
		}
		value = strings.TrimSpace(value)
		if code == "primary_color" && value != "" && !strings.HasPrefix(value, "#") {
			value = "#" + value
		}
		var row models.SysConfig
		err := h.DB.Where("category = ? AND code = ?", "site", code).First(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			uid := me.ID
			row = models.SysConfig{
				Category:  "site",
				Code:      code,
				Value:     value,
				Status:    "active",
				UpdatedBy: &uid,
			}
			if err := h.DB.Create(&row).Error; err != nil {
				response.BizFail(c, "保存失败", 500)
				return
			}
		} else if err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		} else {
			row.Value = value
			uid := me.ID
			row.UpdatedBy = &uid
			if err := h.DB.Save(&row).Error; err != nil {
				response.BizFail(c, "保存失败", 500)
				return
			}
		}
	}
	services.LogAction(h.DB, c, "site", "ok", "site.branding.update", &me, "")
	h.GetBranding(c)
}
