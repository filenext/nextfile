package middleware

import (
	"net/http"
	"strings"

	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func AccessControl(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api/public/") ||
			strings.HasPrefix(c.Request.URL.Path, "/api/files/onlyoffice/callback") {
			c.Next()
			return
		}
		acc := settings.LoadAccess(db)
		ip := ClientIP(c)
		if matchBlacklist(ip, acc.IPBlacklist) {
			response.Fail(c, http.StatusForbidden, "访问被拒绝", 403)
			c.Abort()
			return
		}
		ua := c.GetHeader("User-Agent")
		if matchBlacklist(ua, acc.UABlacklist) {
			response.Fail(c, http.StatusForbidden, "访问被拒绝", 403)
			c.Abort()
			return
		}
		c.Next()
	}
}

func matchBlacklist(value string, patterns []string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(v, strings.ToLower(p)) {
			return true
		}
	}
	return false
}
