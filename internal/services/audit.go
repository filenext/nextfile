package services

import (
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// LogAction 写入 sys_logs。
// tag 约定：
//   - login：登录、登出、登录失败、OAuth 登录
//   - audit：安全/合规敏感操作（用户/权限/存储/安全配置、2FA、系统配置项等）
//   - sync：存储同步任务（创建/执行/定时调度/结果）
//   - 其他（file/storage/share/operation/agent/...）：日常业务操作日志
func LogAction(db *gorm.DB, c *gin.Context, tag, result, action string, user *models.User, remark string) {
	var uid *uint
	username := ""
	if user != nil {
		uid = &user.ID
		username = user.Username
	}
	entry := models.SysLog{
		IP:        middleware.ClientIP(c),
		UserID:    uid,
		Username:  username,
		Tag:       tag,
		Result:    result,
		Action:    action,
		RequestID: middleware.RequestIDFromContext(c),
		Remark:    remark,
	}
	_ = db.Create(&entry).Error
}

// LogSystem 写入系统/后台任务日志（无 HTTP 请求上下文）。
func LogSystem(db *gorm.DB, tag, result, action, remark string) {
	entry := models.SysLog{
		Username: "system",
		Tag:      tag,
		Result:   result,
		Action:   action,
		Remark:   remark,
	}
	_ = db.Create(&entry).Error
}
