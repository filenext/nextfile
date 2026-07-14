package handlers

import (
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type SysLogHandler struct{ DB *gorm.DB }

func logOut(l models.SysLog) gin.H {
	return gin.H{
		"id": l.ID, "created_at": l.CreatedAt, "ip": l.IP,
		"user_id": l.UserID, "username": l.Username, "tag": l.Tag,
		"result": l.Result, "action": l.Action, "request_id": l.RequestID, "remark": l.Remark,
	}
}

func (h *SysLogHandler) List(c *gin.Context) {
	page, pageSize := services.ParsePagination(c, h.DB)
	q := h.DB.Model(&models.SysLog{})
	if kw := c.Query("keyword"); kw != "" {
		like := "%" + kw + "%"
		q = q.Where("action LIKE ? OR username LIKE ? OR remark LIKE ?", like, like, like)
	}
	if uid := c.Query("user_id"); uid != "" {
		q = q.Where("user_id = ?", uid)
	}
	if tag := c.Query("tag"); tag != "" {
		q = q.Where("tag = ?", tag)
	}
	if category := c.Query("category"); category != "" {
		switch category {
		case "login":
			q = q.Where("tag = ?", "login")
		case "audit":
			q = q.Where("tag = ?", "audit")
		case "sync":
			q = q.Where("tag = ?", "sync")
		case "log":
			q = q.Where("tag NOT IN ?", []string{"login", "audit", "sync"})
		}
	}
	if result := c.Query("result"); result != "" {
		switch result {
		case "ok":
			q = q.Where("result IN ?", []string{"ok", "success"})
		case "fail":
			q = q.Where("result IN ?", []string{"fail", "failed"})
		default:
			q = q.Where("result = ?", result)
		}
	}
	var total int64
	q.Count(&total)
	var items []models.SysLog
	q.Order("id desc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, item := range items {
		out = append(out, logOut(item))
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}
