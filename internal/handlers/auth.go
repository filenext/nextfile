package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type AuthHandler struct {
	DB             *gorm.DB
	Cfg            *config.Config
	Limiter        *services.SecurityLoginLimiter
	Captcha        *services.CaptchaStore
	CaptchaLimiter *services.IPRateLimiter
	LDAP           *services.LDAPAuth
	Mailer         *services.Mailer
	Provision      *services.UserProvisionService
}

type loginReq struct {
	Username     string `json:"username" binding:"required"`
	Password     string `json:"password" binding:"required"`
	CaptchaID    string `json:"captcha_id"`
	CaptchaAnswer string `json:"captcha_answer"`
	TOTPCode     string `json:"totp_code"`
	TempToken    string `json:"temp_token"`
}

type profileReq struct {
	RealName *string `json:"real_name"`
	Timezone *string `json:"timezone"`
}

type changePasswordReq struct {
	OldPassword string `json:"old_password" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
}

type registerReq struct {
	Username string `json:"username" binding:"required,min=3,max=64"`
	Email    string `json:"email" binding:"required,email,max=128"`
	Password string `json:"password" binding:"required,min=5,max=128"`
}

type forgotPasswordReq struct {
	Username string `json:"username" binding:"required"`
}

type authResetPasswordReq struct {
	Token       string `json:"token" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
}

type totpLoginReq struct {
	TempToken string `json:"temp_token" binding:"required"`
	Code      string `json:"code" binding:"required"`
}

func (h *AuthHandler) Config(c *gin.Context) {
	sec := settings.LoadSecurity(h.DB)
	oauth := settings.LoadOAuth(h.DB)
	var providers []settings.PublicOAuthProvider
	if oauth.Enabled {
		for _, p := range oauth.Providers {
			if p.Enabled {
				providers = append(providers, settings.PublicOAuthProvider{
					ID: p.ID, Name: p.Name, Type: p.Type, IconURL: p.IconURL,
				})
			}
		}
	}
	response.OK(c, gin.H{
		"allow_register":  services.AllowRegister(h.DB),
		"captcha_enabled": sec.CaptchaEnabled,
		"oauth_enabled":   oauth.Enabled && len(providers) > 0,
		"oauth_providers": providers,
		"password_rules":  services.PasswordRulesText(sec),
	}, "")
}

func (h *AuthHandler) GetCaptcha(c *gin.Context) {
	if h.CaptchaLimiter != nil && !h.CaptchaLimiter.Allow(middleware.ClientIP(c)) {
		response.BizFail(c, "请求过于频繁，请稍后再试", 429)
		return
	}
	sec := settings.LoadSecurity(h.DB)
	ch, err := h.Captcha.Create(sec.Captcha)
	if err != nil {
		response.BizFail(c, "验证码生成失败", 500)
		return
	}
	response.OK(c, ch, "")
}

func (h *AuthHandler) Register(c *gin.Context) {
	if !services.AllowRegister(h.DB) {
		response.BizFail(c, "系统未开放注册", 403)
		return
	}
	var req registerReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	sec := settings.LoadSecurity(h.DB)
	if err := services.ValidatePassword(req.Password, sec); err != nil {
		response.BizFail(c, err.Error(), 422)
		return
	}
	username := strings.TrimSpace(req.Username)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	var exists int64
	h.DB.Model(&models.User{}).Where("username = ?", username).Count(&exists)
	if exists > 0 {
		response.BizFail(c, "用户名已存在", 409)
		return
	}
	h.DB.Model(&models.User{}).Where("email = ?", email).Count(&exists)
	if exists > 0 {
		response.BizFail(c, "邮箱已被注册", 409)
		return
	}
	hash, ntlm, err := security.HashPasswordPair(req.Password)
	if err != nil {
		response.BizFail(c, "密码处理失败", 500)
		return
	}
	u := models.User{
		Username:     username,
		Email:        &email,
		PasswordHash: hash,
		NTLMHash:     ntlm,
		Role:         "user",
		Timezone:     "UTC",
	}
	if err := h.DB.Create(&u).Error; err != nil {
		response.BizFail(c, "注册失败", 500)
		return
	}
	if h.Provision != nil {
		_ = h.Provision.ProvisionUser(u)
	}
	services.LogAction(h.DB, c, "operation", "success", "auth.register", &u, "")
	response.OK(c, gin.H{"username": u.Username}, "注册成功，请登录")
}

func (h *AuthHandler) ForgotPassword(c *gin.Context) {
	var req forgotPasswordReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	username := strings.TrimSpace(req.Username)
	var user models.User
	err := h.DB.Where("username = ?", username).First(&user).Error
	out := gin.H{"message": "若用户名存在，请继续设置新密码"}
	if err != nil {
		response.OK(c, out, "")
		return
	}
	if user.Disabled != 0 {
		response.OK(c, out, "")
		return
	}
	token, err := newResetToken()
	if err != nil {
		response.BizFail(c, "生成重置凭证失败", 500)
		return
	}
	h.DB.Where("user_id = ? AND used_at IS NULL", user.ID).Delete(&models.PasswordResetToken{})
	expires := time.Now().Add(time.Hour)
	if err := h.DB.Create(&models.PasswordResetToken{
		UserID: user.ID, Token: token, ExpiresAt: expires,
	}).Error; err != nil {
		response.BizFail(c, "生成重置凭证失败", 500)
		return
	}
	services.LogAction(h.DB, c, "audit", "success", "auth.forgot_password", &user, "")
	emailCfg := settings.LoadEmail(h.DB)
	if emailCfg.Enabled && user.Email != nil && *user.Email != "" {
		link := publicBaseURL(c) + "/login?mode=reset&token=" + token
		body, _ := services.RenderTemplate(emailCfg.Templates.ResetPassword, map[string]string{
			"username": user.Username,
			"link":     link,
			"site_name": loadSiteName(h.DB),
		})
		_ = h.Mailer.Send(emailCfg, *user.Email, "重置密码", body)
		out["message"] = "若用户名存在，重置邮件已发送"
	} else {
		out["reset_token"] = token
		out["expires_at"] = expires
	}
	response.OK(c, out, "")
}

func (h *AuthHandler) ResetPassword(c *gin.Context) {
	var req authResetPasswordReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	sec := settings.LoadSecurity(h.DB)
	if err := services.ValidatePassword(req.NewPassword, sec); err != nil {
		response.BizFail(c, err.Error(), 422)
		return
	}
	var row models.PasswordResetToken
	if err := h.DB.Where("token = ?", strings.TrimSpace(req.Token)).First(&row).Error; err != nil {
		response.BizFail(c, "重置链接无效或已过期", 400)
		return
	}
	if row.UsedAt != nil || time.Now().After(row.ExpiresAt) {
		response.BizFail(c, "重置链接无效或已过期", 400)
		return
	}
	var user models.User
	if err := h.DB.First(&user, row.UserID).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	if user.Disabled != 0 {
		response.BizFail(c, "账号已禁用", 400)
		return
	}
	hash, ntlm, err := security.HashPasswordPair(req.NewPassword)
	if err != nil {
		response.BizFail(c, "密码处理失败", 500)
		return
	}
	now := time.Now()
	h.DB.Model(&user).Updates(map[string]interface{}{"password_hash": hash, "ntlm_hash": ntlm})
	h.DB.Model(&row).Update("used_at", now)
	services.LogAction(h.DB, c, "audit", "success", "auth.reset_password", &user, "")
	response.OK(c, nil, "密码已重置，请登录")
}

func newResetToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func userPayload(db *gorm.DB, u models.User) gin.H {
	out := gin.H{
		"user_id": u.ID, "username": u.Username,
		"is_admin": u.IsAdmin(), "is_superadmin": u.IsSuperAdmin(),
		"role": u.Role, "is_system": u.IsSystemUser(),
		"real_name": u.RealName, "department_id": u.DepartmentID,
		"timezone": u.Timezone, "avatar_url": u.AvatarURL,
		"totp_enabled": u.TOTPEnabled != 0,
	}
	if u.DepartmentID != nil {
		var dept models.Department
		if err := db.First(&dept, *u.DepartmentID).Error; err == nil {
			out["department_name"] = dept.Name
		}
	}
	return out
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req loginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	ip := middleware.ClientIP(c)
	if locked, wait := h.Limiter.AssertAllowed(ip); locked {
		response.BizFail(c, "登录失败过多，请 "+itoa(wait)+" 秒后重试", 429)
		return
	}
	sec := settings.LoadSecurity(h.DB)
	if sec.CaptchaEnabled {
		if !h.Captcha.Verify(req.CaptchaID, strings.TrimSpace(req.CaptchaAnswer)) {
			response.BizFail(c, "验证码错误", 400)
			return
		}
	}
	user, err := h.authenticateUser(req.Username, req.Password)
	if err != nil {
		h.onLoginFail(c, req.Username, ip, err.Error())
		return
	}
	if user.Disabled != 0 {
		h.onLoginFail(c, req.Username, ip, "账号已禁用")
		return
	}
	if !user.CanWebLogin() {
		h.onLoginFail(c, req.Username, ip, "该账号禁止 Web 登录")
		return
	}
	if h.needTOTP(*user, sec) {
		temp, err := services.CreateTempToken(h.Cfg.SecretKey, h.Cfg.JWTAlgorithm, user.ID, user.Username, user.Role, 5)
		if err != nil {
			response.BizFail(c, "签发凭证失败", 500)
			return
		}
		response.OK(c, gin.H{"need_totp": true, "temp_token": temp}, "请输入双因素验证码")
		return
	}
	h.finishLogin(c, *user, ip)
}

func (h *AuthHandler) loginTOTP(c *gin.Context) {
	var req totpLoginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	claims, err := security.ParseToken(h.Cfg.SecretKey, h.Cfg.JWTAlgorithm, req.TempToken)
	if err != nil || claims.Purpose != "totp" {
		response.BizFail(c, "临时凭证无效", 401)
		return
	}
	var user models.User
	if err := h.DB.First(&user, claims.UserID).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	if user.TOTPSecret == nil || !services.VerifyTOTP(*user.TOTPSecret, req.Code) {
		response.BizFail(c, "验证码错误", 400)
		return
	}
	if !user.CanWebLogin() {
		response.BizFail(c, "该账号禁止 Web 登录", 403)
		return
	}
	ip := middleware.ClientIP(c)
	h.finishLogin(c, user, ip)
}

func (h *AuthHandler) VerifyTOTP(c *gin.Context) {
	h.loginTOTP(c)
}

func (h *AuthHandler) needTOTP(user models.User, sec settings.Security) bool {
	return user.TOTPEnabled != 0
}

func (h *AuthHandler) authenticateUser(username, password string) (*models.User, error) {
	ldapCfg := settings.LoadLDAP(h.DB)
	if ldapCfg.Enabled {
		if lu, err := h.LDAP.Authenticate(ldapCfg, username, password); err == nil {
			return h.findOrCreateLDAPUser(lu)
		}
	}
	var user models.User
	if err := h.DB.Where("username = ?", username).First(&user).Error; err != nil {
		return nil, errAuth("用户名或密码错误")
	}
	if !security.VerifyPassword(password, user.PasswordHash) {
		return nil, errAuth("用户名或密码错误")
	}
	return &user, nil
}

func (h *AuthHandler) findOrCreateLDAPUser(lu *services.LDAPUser) (*models.User, error) {
	var user models.User
	if err := h.DB.Where("username = ?", lu.Username).First(&user).Error; err == nil {
		return &user, nil
	}
	hash, ntlm, _ := security.HashPasswordPair(hex.EncodeToString(mustRand(16)))
	var email *string
	if lu.Email != "" {
		e := strings.ToLower(lu.Email)
		email = &e
	}
	user = models.User{
		Username: lu.Username, Email: email, PasswordHash: hash, NTLMHash: ntlm, Role: "user", Timezone: "UTC",
	}
	if err := h.DB.Create(&user).Error; err != nil {
		return nil, err
	}
	if h.Provision != nil {
		_ = h.Provision.ProvisionUser(user)
	}
	return &user, nil
}

type authErr string

func (e authErr) Error() string { return string(e) }
func errAuth(msg string) error  { return authErr(msg) }

func mustRand(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func (h *AuthHandler) finishLogin(c *gin.Context, user models.User, ip string) {
	h.Limiter.Clear(ip)
	token, _, err := security.CreateToken(h.Cfg.SecretKey, h.Cfg.JWTAlgorithm, h.Cfg.JWTExpireDays, user.ID, user.Username, user.Role)
	if err != nil {
		response.BizFail(c, "签发凭证失败", 500)
		return
	}
	services.LogAction(h.DB, c, "login", "success", "login", &user, "")
	response.OK(c, gin.H{"token": token, "user": userPayload(h.DB, user)}, "登录成功")
}

func (h *AuthHandler) onLoginFail(c *gin.Context, username, ip, msg string) {
	if h.Limiter.RecordFailure(ip) {
		services.LogAction(h.DB, c, "audit", "success", "auth.login_rate_limited", nil, msg)
	}
	services.LogAction(h.DB, c, "login", "failed", "login", nil, msg)
	response.BizFail(c, msg, 400)
}

func (h *AuthHandler) Me(c *gin.Context) {
	u := middleware.CurrentUser(c)
	response.OK(c, userPayload(h.DB, u), "")
}

func (h *AuthHandler) Profile(c *gin.Context) {
	var req profileReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	u := middleware.CurrentUser(c)
	updates := map[string]interface{}{}
	if req.RealName != nil {
		updates["real_name"] = req.RealName
	}
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) != "" {
		updates["timezone"] = strings.TrimSpace(*req.Timezone)
	}
	if len(updates) > 0 {
		h.DB.Model(&u).Updates(updates)
		h.DB.First(&u, u.ID)
	}
	services.LogAction(h.DB, c, "operation", "success", "auth.profile.update", &u, "个人信息")
	response.OK(c, userPayload(h.DB, u), "已保存")
}

func (h *AuthHandler) Logout(c *gin.Context) {
	u := middleware.CurrentUser(c)
	h.revokeCurrentToken(c)
	services.LogAction(h.DB, c, "login", "success", "logout", &u, "")
	response.OK(c, nil, "已退出")
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	var req changePasswordReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	sec := settings.LoadSecurity(h.DB)
	if err := services.ValidatePassword(req.NewPassword, sec); err != nil {
		response.BizFail(c, err.Error(), 422)
		return
	}
	u := middleware.CurrentUser(c)
	if !security.VerifyPassword(req.OldPassword, u.PasswordHash) {
		response.BizFail(c, "原密码错误", 400)
		return
	}
	hash, ntlm, err := security.HashPasswordPair(req.NewPassword)
	if err != nil {
		response.BizFail(c, "密码处理失败", 500)
		return
	}
	h.DB.Model(&u).Updates(map[string]interface{}{"password_hash": hash, "ntlm_hash": ntlm})
	h.revokeCurrentToken(c)
	services.LogAction(h.DB, c, "audit", "success", "auth.change_password", &u, "")
	response.OK(c, nil, "密码修改成功，请重新登录")
}

func (h *AuthHandler) revokeCurrentToken(c *gin.Context) {
	claims, ok := c.Get(middleware.ContextClaimsKey)
	if !ok {
		return
	}
	cl := claims.(*security.Claims)
	var exp *time.Time
	if cl.ExpiresAt != nil {
		t := cl.ExpiresAt.Time
		exp = &t
	}
	h.DB.Create(&models.AuthRevokedToken{JTI: cl.ID, RevokedAt: time.Now(), ExpiresAt: exp})
}

func (h *AuthHandler) Timezones(c *gin.Context) {
	zones := []string{"UTC", "Asia/Shanghai", "Asia/Hong_Kong", "Asia/Tokyo", "America/New_York", "Europe/London"}
	response.OK(c, gin.H{"items": zones}, "")
}

func itoa(n int) string {
	if n <= 0 {
		return "0"
	}
	buf := []byte{}
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	return string(buf)
}

func Health(c *gin.Context) {
	response.OK(c, nil, "ok")
}
