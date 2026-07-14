package handlers

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type AdminOverviewHandler struct {
	DB  *gorm.DB
	Cfg *config.Config
}

func (h *AdminOverviewHandler) Get(c *gin.Context) {
	var activeUsers, storages, agents, syncTasks int64
	h.DB.Model(&models.User{}).Where("disabled = ?", 0).Count(&activeUsers)
	h.DB.Model(&models.Storage{}).Where("enabled = ?", 1).Count(&storages)
	h.DB.Model(&models.Agent{}).Where("enabled = ?", 1).Count(&agents)
	h.DB.Model(&models.StorageSync{}).Count(&syncTasks)

	var logs []models.SysLog
	h.DB.Order("id desc").Limit(8).Find(&logs)
	activity := make([]gin.H, 0, len(logs))
	for _, item := range logs {
		activity = append(activity, gin.H{
			"id":         item.ID,
			"title":      overviewActivityTitle(item),
			"created_at": item.CreatedAt,
		})
	}

	chart := overviewChart(h.DB, 12)

	diskPaths := []string{"/"}
	if h.Cfg != nil && h.Cfg.StorageLocalRoot != "" {
		if abs, err := filepath.Abs(h.Cfg.StorageLocalRoot); err == nil {
			diskPaths = append([]string{abs}, diskPaths...)
		} else {
			diskPaths = append([]string{h.Cfg.StorageLocalRoot}, diskPaths...)
		}
	}
	server := services.CollectSystemStats(diskPaths...)

	response.OK(c, gin.H{
		"stats": gin.H{
			"active_users": activeUsers,
			"storages":     storages,
			"agents":       agents,
			"sync_tasks":   syncTasks,
		},
		"activity": activity,
		"chart":    chart,
		"server":   server,
	}, "")
}

func overviewActivityTitle(l models.SysLog) string {
	label := overviewActionLabel(l.Action)
	remark := strings.TrimSpace(l.Remark)
	if remark != "" {
		return label + "「" + remark + "」"
	}
	if l.Username != "" && l.Username != "system" {
		return label + " · " + l.Username
	}
	return label
}

func overviewActionLabel(action string) string {
	labels := map[string]string{
		"login":                    "用户登录",
		"login.oauth":              "OAuth 登录",
		"logout":                   "用户登出",
		"user.create":              "创建用户",
		"user.update":              "更新用户",
		"user.delete":              "删除用户",
		"user.enabled":             "启用用户",
		"user.disabled":            "禁用用户",
		"user.reset_password":      "重置用户密码",
		"auth.change_password":     "修改密码",
		"auth.forgot_password":     "发起找回密码",
		"auth.reset_password":      "完成密码重置",
		"auth.totp.enable":         "启用双因素认证",
		"auth.totp.disable":        "关闭双因素认证",
		"storage.create":           "新增存储源",
		"storage.update":           "更新存储源",
		"storage.delete":           "删除存储源",
		"storage.oauth.authorize":  "云盘 OAuth 授权",
		"storage_sync.create":      "创建同步任务",
		"storage_sync.update":      "更新同步任务",
		"storage_sync.delete":      "删除同步任务",
		"storage_sync.run.trigger": "触发同步任务",
		"storage_sync.run.success": "同步任务完成",
		"storage_sync.run.failed":  "同步任务失败",
		"storage_sync.run.start":   "同步任务开始",
		"agent.create":             "创建智能体",
		"agent.update":             "更新智能体",
		"agent.delete":             "删除智能体",
		"permission.mount.create":  "添加存储挂载",
		"permission.mount.update":  "更新存储挂载",
		"permission.mount.delete":  "删除存储挂载",
		"permission.acl.create":    "添加路径 ACL",
		"permission.acl.update":    "更新路径 ACL",
		"permission.acl.delete":    "删除路径 ACL",
		"sys_config.create":        "创建系统配置",
		"sys_config.update":        "更新系统配置",
		"sys_config.delete":        "删除系统配置",
		"plugin.register":          "注册插件",
		"plugin.update":            "更新插件",
		"plugin.delete":            "删除插件",
		"file.upload":              "上传文件",
		"file.delete":              "删除文件",
		"share.create":             "创建分享",
	}
	if v, ok := labels[action]; ok {
		return v
	}
	if strings.HasPrefix(action, "settings.") && strings.HasSuffix(action, ".update") {
		section := strings.TrimSuffix(strings.TrimPrefix(action, "settings."), ".update")
		return "更新系统设置 · " + section
	}
	return action
}

func overviewChart(db *gorm.DB, days int) []gin.H {
	if days < 1 {
		days = 12
	}
	now := time.Now()
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -(days - 1))
	buckets := make([]int, days)
	labels := make([]string, days)
	for i := 0; i < days; i++ {
		d := start.AddDate(0, 0, i)
		labels[i] = fmt.Sprintf("%02d-%02d", d.Month(), d.Day())
	}

	var logs []models.SysLog
	db.Select("created_at").Where("created_at >= ?", start).Find(&logs)
	for _, item := range logs {
		idx := int(item.CreatedAt.In(now.Location()).Sub(start).Hours() / 24)
		if idx >= 0 && idx < days {
			buckets[idx]++
		}
	}

	out := make([]gin.H, days)
	max := 0
	for _, n := range buckets {
		if n > max {
			max = n
		}
	}
	for i := 0; i < days; i++ {
		height := 0
		if max > 0 {
			height = int(float64(buckets[i]) / float64(max) * 100)
			if buckets[i] > 0 && height < 12 {
				height = 12
			}
		}
		out[i] = gin.H{
			"label":  labels[i],
			"count":  buckets[i],
			"height": height,
		}
	}
	return out
}
