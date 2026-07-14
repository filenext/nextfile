package handlers

import (
	"strconv"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/gin-gonic/gin"
)

type AIDirectoryHandler struct {
	AIDir *services.AIDirectoryService
}

type aiDirPutReq struct {
	StorageID string `json:"storage_id" binding:"required"`
	Path      string `json:"path" binding:"required"`
	AgentID   string `json:"agent_id" binding:"required"`
	Enabled   *bool  `json:"enabled"`
	Inherit   *bool  `json:"inherit"`
}

func (h *AIDirectoryHandler) Status(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := c.Query("path")
	sid, err := strconv.ParseUint(storageID, 10, 64)
	if err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	response.OK(c, h.AIDir.Status(user, uint(sid), path), "")
}

func (h *AIDirectoryHandler) List(c *gin.Context) {
	items, err := h.AIDir.List()
	if err != nil {
		response.BizFail(c, "查询失败", 500)
		return
	}
	out := make([]map[string]interface{}, 0, len(items))
	for _, item := range items {
		out = append(out, services.ConfigOut(item))
	}
	response.OK(c, out, "")
}

func (h *AIDirectoryHandler) Put(c *gin.Context) {
	var req aiDirPutReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	sid, err := strconv.ParseUint(req.StorageID, 10, 64)
	if err != nil {
		response.BizFail(c, "storage_id 无效", 400)
		return
	}
	aid, err := strconv.ParseUint(req.AgentID, 10, 64)
	if err != nil {
		response.BizFail(c, "agent_id 无效", 400)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	inherit := true
	if req.Inherit != nil {
		inherit = *req.Inherit
	}
	cfg, err := h.AIDir.Upsert(uint(sid), storage.NormalizeVirtual(req.Path), uint(aid), enabled, inherit)
	if err != nil {
		response.BizFail(c, "保存失败", 500)
		return
	}
	response.OK(c, services.ConfigOut(*cfg), "已保存")
}

func (h *AIDirectoryHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	if err := h.AIDir.Delete(uint(id)); err != nil {
		response.BizFail(c, "删除失败", 500)
		return
	}
	response.OK(c, nil, "已删除")
}

func (h *AIDirectoryHandler) Reindex(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := c.Query("path")
	sid, err := strconv.ParseUint(storageID, 10, 64)
	if err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if err := h.AIDir.Reindex(uint(sid), path); err != nil {
		response.BizFail(c, err.Error(), 500)
		return
	}
	response.OK(c, nil, "已开始后台重索引")
}

func (h *AIDirectoryHandler) Documents(c *gin.Context) {
	storageID := c.Query("storage_id")
	path := c.Query("path")
	sid, err := strconv.ParseUint(storageID, 10, 64)
	if err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	user := middleware.CurrentUser(c)
	if !h.AIDir.CanUseAI(user, uint(sid), path) {
		response.BizFail(c, "无权访问", 403)
		return
	}
	docs, err := h.AIDir.Docs.ListInScope(uint(sid), path)
	if err != nil {
		response.BizFail(c, "查询失败", 500)
		return
	}
	out := make([]map[string]interface{}, 0, len(docs))
	for _, d := range docs {
		if d.Path != "" && h.AIDir.Perm != nil && !h.AIDir.Perm.Can(user, uint(sid), d.Path, services.PermRead) {
			continue
		}
		out = append(out, services.DocumentOut(d))
	}
	response.OK(c, out, "")
}
