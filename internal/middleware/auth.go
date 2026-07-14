package middleware

import (
	"net/http"
	"strings"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const ContextUserKey = "current_user"
const ContextClaimsKey = "claims"

func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		rid := c.GetHeader("X-Request-ID")
		if rid == "" {
			rid = uuid.New().String()
		}
		c.Header("X-Request-ID", rid)
		c.Set("request_id", rid)
		c.Next()
	}
}

func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		// SAMEORIGIN：允许同源 iframe（PDF/文本预览）；禁止跨站嵌入
		c.Header("X-Frame-Options", "SAMEORIGIN")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Next()
	}
}

func CORS(cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := cfg.CORSOrigins
		if origin == "*" {
			c.Header("Access-Control-Allow-Origin", "*")
		} else {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
		}
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func ExtractToken(c *gin.Context) string {
	auth := c.GetHeader("Authorization")
	if auth != "" {
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			return strings.TrimSpace(auth[7:])
		}
		return strings.TrimSpace(auth)
	}
	return strings.TrimSpace(c.Query("token"))
}

func Auth(cfg *config.Config, db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := ExtractToken(c)
		if token == "" {
			response.Fail(c, http.StatusUnauthorized, "未登录", 401)
			c.Abort()
			return
		}
		claims, err := security.ParseToken(cfg.SecretKey, cfg.JWTAlgorithm, token)
		if err != nil {
			response.Fail(c, http.StatusUnauthorized, "登录已过期", 401)
			c.Abort()
			return
		}
		var revoked []models.AuthRevokedToken
		if err := db.Select("id").Where("jti = ?", claims.ID).Limit(1).Find(&revoked).Error; err != nil {
			response.Fail(c, http.StatusInternalServerError, "认证检查失败", 500)
			c.Abort()
			return
		}
		if len(revoked) > 0 {
			response.Fail(c, http.StatusUnauthorized, "登录已失效，请重新登录", 401)
			c.Abort()
			return
		}
		var user models.User
		if err := db.First(&user, claims.UserID).Error; err != nil {
			response.Fail(c, http.StatusUnauthorized, "用户不存在", 401)
			c.Abort()
			return
		}
		if user.Disabled != 0 {
			response.Fail(c, http.StatusForbidden, "账号已禁用", 403)
			c.Abort()
			return
		}
		c.Set(ContextUserKey, user)
		c.Set(ContextClaimsKey, claims)
		c.Next()
	}
}

func RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		u, ok := c.MustGet(ContextUserKey).(models.User)
		if !ok || !u.IsAdmin() {
			response.Fail(c, http.StatusForbidden, "需要管理员权限", 403)
			c.Abort()
			return
		}
		c.Next()
	}
}

func ClientIP(c *gin.Context) string {
	xff := c.GetHeader("X-Forwarded-For")
	if xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return c.ClientIP()
}

func RequestIDFromContext(c *gin.Context) string {
	if v, ok := c.Get("request_id"); ok {
		return v.(string)
	}
	return ""
}

func CurrentUser(c *gin.Context) models.User {
	return c.MustGet(ContextUserKey).(models.User)
}
