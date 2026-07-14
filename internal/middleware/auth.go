package middleware

import (
	"net/http"
	"strings"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const ContextUserKey = "current_user"
const ContextClaimsKey = "claims"
const ContextTokenConstraintsKey = "token_constraints"
const ContextAuthViaPATKey = "auth_via_pat"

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
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID, X-API-Key")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func ExtractToken(c *gin.Context) string {
	if key := strings.TrimSpace(c.GetHeader("X-API-Key")); key != "" {
		return key
	}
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
	pat := services.NewPATService(db, services.NewPermissionService(db))
	return AuthWithPAT(cfg, db, pat)
}

func AuthWithPAT(cfg *config.Config, db *gorm.DB, pat *services.PATService) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := ExtractToken(c)
		if token == "" {
			response.Fail(c, http.StatusUnauthorized, "未登录", 401)
			c.Abort()
			return
		}
		if services.IsPAT(token) {
			user, tc, err := pat.Authenticate(token)
			if err != nil {
				response.Fail(c, http.StatusUnauthorized, err.Error(), 401)
				c.Abort()
				return
			}
			c.Set(ContextUserKey, *user)
			c.Set(ContextTokenConstraintsKey, tc)
			c.Set(ContextAuthViaPATKey, true)
			c.Next()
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

// RequireSuperAdmin 管理后台删除类操作：仅超级管理员。
func RequireSuperAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		u, ok := c.MustGet(ContextUserKey).(models.User)
		if !ok || !u.IsSuperAdmin() {
			response.Fail(c, http.StatusForbidden, "需要超级管理员权限", 403)
			c.Abort()
			return
		}
		c.Next()
	}
}

func ClientIP(c *gin.Context) string {
	if xff := c.GetHeader("X-Forwarded-For"); xff != "" {
		ip := strings.TrimSpace(strings.Split(xff, ",")[0])
		if ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(c.GetHeader("X-Real-IP")); xri != "" {
		return xri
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

func TokenConstraints(c *gin.Context) (*services.TokenConstraints, bool) {
	v, ok := c.Get(ContextTokenConstraintsKey)
	if !ok || v == nil {
		return nil, false
	}
	tc, ok := v.(*services.TokenConstraints)
	return tc, ok && tc != nil
}

// CanPath 应用 JWT 全量权限或 PAT 收紧公式。
func CanPath(c *gin.Context, perm *services.PermissionService, user models.User, storageID uint, path string, bit int) bool {
	tc, ok := TokenConstraints(c)
	if ok {
		return perm.CanWithToken(user, storageID, path, bit, tc)
	}
	return perm.Can(user, storageID, path, bit)
}
