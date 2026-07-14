package handlers

import (
	"os"
	"strings"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type AdminSettingsHandler struct {
	DB      *gorm.DB
	Cfg     *config.Config
	Manager *storage.Manager
	Mailer  *services.Mailer
	LDAP    *services.LDAPAuth
	Captcha *services.CaptchaStore
	Gateway interface{ Reload() }
}

var settingsSections = map[string]func(*gorm.DB) any{
	"general":     func(db *gorm.DB) any { return settings.LoadGeneral(db) },
	"oauth":          func(db *gorm.DB) any { return settings.LoadOAuth(db) },
	"cloud_storage":  func(db *gorm.DB) any { return settings.LoadCloudStorage(db) },
	"security":       func(db *gorm.DB) any { return settings.LoadSecurity(db) },
	"access":      func(db *gorm.DB) any { return settings.LoadAccess(db) },
	"email":       func(db *gorm.DB) any { return settings.LoadEmail(db) },
	"ldap":        func(db *gorm.DB) any { return settings.LoadLDAP(db) },
	"onlyoffice":  func(db *gorm.DB) any { return settings.LoadOnlyOffice(db) },
	"gateway":     func(db *gorm.DB) any { return settings.LoadGateway(db) },
}

func (h *AdminSettingsHandler) Get(c *gin.Context) {
	section := c.Param("section")
	if section == "general" {
		response.OK(c, h.enrichGeneral(settings.LoadGeneral(h.DB)), "")
		return
	}
	loader, ok := settingsSections[section]
	if !ok {
		response.BizFail(c, "未知配置分区", 404)
		return
	}
	response.OK(c, loader(h.DB), "")
}

func (h *AdminSettingsHandler) Put(c *gin.Context) {
	section := c.Param("section")
	u := middleware.CurrentUser(c)
	var updatedBy *uint
	if u.ID > 0 {
		updatedBy = &u.ID
	}
	switch section {
	case "general":
		var body settings.General
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if body.PageSize < 1 || body.PageSize > 200 {
			response.BizFail(c, "分页条数需在 1–200", 422)
			return
		}
		absRoot, err := normalizeLocalFilesRoot(body.LocalFilesRoot)
		if err != nil {
			if err == os.ErrInvalid {
				response.BizFail(c, "请填写本地文件根目录", 422)
				return
			}
			response.BizFail(c, "无法创建或访问目录: "+err.Error(), 422)
			return
		}
		body.LocalFilesRoot = absRoot
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
		if err := h.syncPrimaryLocalBasePath(absRoot); err != nil {
			response.BizFail(c, "已保存配置，但同步默认本地存储失败: "+err.Error(), 500)
			return
		}
	case "oauth":
		var body settings.OAuth
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	case "cloud_storage":
		var body settings.CloudStorage
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	case "security":
		var body settings.Security
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		body.Captcha = settings.NormalizeCaptcha(body.Captcha)
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	case "access":
		var body settings.Access
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	case "email":
		var body settings.Email
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	case "ldap":
		var body settings.LDAP
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	case "onlyoffice":
		var body settings.OnlyOffice
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if body.VersionKeep < 1 {
			body.VersionKeep = 5
		}
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
	case "gateway":
		var body settings.Gateway
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BizFail(c, "参数错误", 422)
			return
		}
		if body.WebDAV.Port <= 0 {
			body.WebDAV.Port = 8082
		}
		if body.FTP.Port <= 0 {
			body.FTP.Port = 2121
		}
		if body.FTP.PasvMinPort <= 0 {
			body.FTP.PasvMinPort = 2122
		}
		if body.FTP.PasvMaxPort <= 0 {
			body.FTP.PasvMaxPort = 2131
		}
		if body.FTP.PasvMaxPort < body.FTP.PasvMinPort {
			body.FTP.PasvMaxPort = body.FTP.PasvMinPort
		}
		if body.SFTP.Port <= 0 {
			body.SFTP.Port = 2222
		}
		if body.S3.Port <= 0 {
			body.S3.Port = 9000
		}
		if body.SMB.Port <= 0 {
			body.SMB.Port = 445
		}
		if strings.TrimSpace(body.SMB.ShareName) == "" {
			body.SMB.ShareName = "nextfile"
		}
		if body.NFS.Port <= 0 {
			body.NFS.Port = 2049
		}
		if err := settings.SaveSection(h.DB, section, body, updatedBy); err != nil {
			response.BizFail(c, "保存失败", 500)
			return
		}
		if h.Gateway != nil {
			h.Gateway.Reload()
		}
	default:
		response.BizFail(c, "未知配置分区", 404)
		return
	}
	tag := "operation"
	switch section {
	case "oauth", "cloud_storage", "security", "access", "ldap":
		tag = "audit"
	}
	services.LogAction(h.DB, c, tag, "success", "settings."+section+".update", &u, section)
	if section == "general" {
		response.OK(c, h.enrichGeneral(settings.LoadGeneral(h.DB)), "已保存")
		return
	}
	response.OK(c, settingsSections[section](h.DB), "已保存")
}

type emailTestReq struct {
	To string `json:"to" binding:"required,email"`
}

func (h *AdminSettingsHandler) TestEmail(c *gin.Context) {
	var req emailTestReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "请填写有效邮箱", 422)
		return
	}
	cfg := settings.LoadEmail(h.DB)
	body, err := services.RenderTemplate(cfg.Templates.Test, map[string]string{
		"site_name": "NextFile",
	})
	if err != nil {
		body = cfg.Templates.Test
	}
	if err := h.Mailer.Send(cfg, req.To, "NextFile 测试邮件", body); err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	response.OK(c, nil, "测试邮件已发送")
}

func (h *AdminSettingsHandler) TestLDAP(c *gin.Context) {
	cfg := settings.LoadLDAP(h.DB)
	if err := h.LDAP.Test(cfg); err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	response.OK(c, nil, "LDAP 连接成功")
}

func (h *AdminSettingsHandler) CaptchaPreview(c *gin.Context) {
	var cfg settings.CaptchaConfig
	if err := c.ShouldBindJSON(&cfg); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	img, err := h.Captcha.Preview(settings.NormalizeCaptcha(cfg))
	if err != nil {
		response.BizFail(c, "验证码生成失败", 500)
		return
	}
	response.OK(c, gin.H{"image_base64": img}, "")
}

func (h *AdminSettingsHandler) TOTPSetup(c *gin.Context) {
	u := middleware.CurrentUser(c)
	brandingName := loadSiteName(h.DB)
	secret, otpURL, err := services.GenerateTOTPSecret(brandingName, u.Username)
	if err != nil {
		response.BizFail(c, "生成密钥失败", 500)
		return
	}
	h.DB.Model(&u).Updates(map[string]interface{}{"totp_secret": secret, "totp_enabled": 0})
	services.LogAction(h.DB, c, "audit", "success", "auth.totp.setup", &u, "")
	response.OK(c, gin.H{
		"secret":  secret,
		"otp_url": otpURL,
		"qr_url":  services.QRCodeURL(otpURL),
	}, "请使用验证器扫码并输入验证码确认")
}

type totpConfirmReq struct {
	Code string `json:"code" binding:"required"`
}

func (h *AdminSettingsHandler) TOTPConfirm(c *gin.Context) {
	var req totpConfirmReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "请输入验证码", 422)
		return
	}
	u := middleware.CurrentUser(c)
	var user models.User
	if err := h.DB.First(&user, u.ID).Error; err != nil || user.TOTPSecret == nil {
		response.BizFail(c, "请先发起 2FA 设置", 400)
		return
	}
	if !services.VerifyTOTP(*user.TOTPSecret, req.Code) {
		response.BizFail(c, "验证码错误", 400)
		return
	}
	h.DB.Model(&user).Update("totp_enabled", 1)
	services.LogAction(h.DB, c, "audit", "success", "auth.totp.enable", &u, "")
	response.OK(c, nil, "双因素认证已启用")
}

func (h *AdminSettingsHandler) TOTPDisable(c *gin.Context) {
	var req totpConfirmReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "请输入验证码", 422)
		return
	}
	u := middleware.CurrentUser(c)
	if settings.LoadSecurity(h.DB).Admin2FAEnabled && u.IsAdmin() {
		response.BizFail(c, "管理员已被要求强制开启双因素认证，无法关闭", 400)
		return
	}
	var user models.User
	if err := h.DB.First(&user, u.ID).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	if user.TOTPEnabled == 0 || user.TOTPSecret == nil {
		response.BizFail(c, "未启用双因素认证", 400)
		return
	}
	if !services.VerifyTOTP(*user.TOTPSecret, req.Code) {
		response.BizFail(c, "验证码错误", 400)
		return
	}
	h.DB.Model(&user).Updates(map[string]interface{}{"totp_enabled": 0, "totp_secret": nil})
	services.LogAction(h.DB, c, "audit", "success", "auth.totp.disable", &u, "")
	response.OK(c, nil, "双因素认证已关闭")
}

func (h *AdminSettingsHandler) TOTPStatus(c *gin.Context) {
	u := middleware.CurrentUser(c)
	var user models.User
	_ = h.DB.First(&user, u.ID)
	enforced := settings.LoadSecurity(h.DB).Admin2FAEnabled && user.IsAdmin()
	response.OK(c, gin.H{
		"enabled":            user.TOTPEnabled != 0,
		"enforced":           enforced,
		"admin_2fa_required": enforced,
	}, "")
}

func loadSiteName(db *gorm.DB) string {
	var row models.SysConfig
	if err := db.Where("category = ? AND code = ?", "site", "site_name").First(&row).Error; err == nil {
		return strings.TrimSpace(row.Value)
	}
	return "NextFile"
}
