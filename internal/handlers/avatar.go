package handlers

import (
	"fmt"
	"strconv"

	"github.com/filenext/nextfile/internal/avatars"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type AvatarHandler struct {
	DB     *gorm.DB
	Avatar *avatars.Service
}

type avatarPresetReq struct {
	Preset string `json:"preset" binding:"required"`
}

func (h *AvatarHandler) UploadUserAvatar(c *gin.Context) {
	u := middleware.CurrentUser(c)
	url, err := h.saveUpload(c, "users", u.ID)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	h.DB.Model(&u).Update("avatar_url", url)
	u.AvatarURL = &url
	services.LogAction(h.DB, c, "operation", "success", "auth.avatar.upload", &u, "")
	response.OK(c, userPayload(h.DB, u), "头像已更新")
}

func (h *AvatarHandler) SetUserAvatarPreset(c *gin.Context) {
	u := middleware.CurrentUser(c)
	url, err := h.setPreset(c)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	h.Avatar.RemoveCustom("users", u.ID)
	h.DB.Model(&u).Update("avatar_url", url)
	u.AvatarURL = &url
	services.LogAction(h.DB, c, "operation", "success", "auth.avatar.preset", &u, url)
	response.OK(c, userPayload(h.DB, u), "头像已更新")
}

func (h *AvatarHandler) DeleteUserAvatar(c *gin.Context) {
	u := middleware.CurrentUser(c)
	h.Avatar.RemoveCustom("users", u.ID)
	h.DB.Model(&u).Update("avatar_url", nil)
	u.AvatarURL = nil
	services.LogAction(h.DB, c, "operation", "success", "auth.avatar.delete", &u, "")
	response.OK(c, userPayload(h.DB, u), "已恢复默认头像")
}

func (h *AvatarHandler) UploadUserAvatarAdmin(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("uid"))
	var u models.User
	if err := h.DB.First(&u, id).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	url, err := h.saveUpload(c, "users", u.ID)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	h.DB.Model(&u).Update("avatar_url", url)
	u.AvatarURL = &url
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "operation", "success", "user.avatar.upload", &me, u.Username)
	response.OK(c, userOut(h.DB, u), "头像已更新")
}

func (h *AvatarHandler) SetUserAvatarPresetAdmin(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("uid"))
	var u models.User
	if err := h.DB.First(&u, id).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	url, err := h.setPreset(c)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	h.Avatar.RemoveCustom("users", u.ID)
	h.DB.Model(&u).Update("avatar_url", url)
	u.AvatarURL = &url
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "operation", "success", "user.avatar.preset", &me, u.Username)
	response.OK(c, userOut(h.DB, u), "头像已更新")
}

func (h *AvatarHandler) DeleteUserAvatarAdmin(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("uid"))
	var u models.User
	if err := h.DB.First(&u, id).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	h.Avatar.RemoveCustom("users", u.ID)
	h.DB.Model(&u).Update("avatar_url", nil)
	u.AvatarURL = nil
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "operation", "success", "user.avatar.delete", &me, u.Username)
	response.OK(c, userOut(h.DB, u), "已恢复默认头像")
}

func (h *AvatarHandler) UploadAgentAvatar(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	var agent models.Agent
	if err := h.DB.First(&agent, id).Error; err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	url, err := h.saveUpload(c, "agents", uint(id))
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	h.DB.Model(&agent).Update("avatar_url", url)
	agent.AvatarURL = &url
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "agent", "ok", "agent.avatar.upload", &me, agent.Name)
	response.OK(c, agentOut(agent, true, h.loadAgentAccessRules(agent.ID)), "头像已更新")
}

func (h *AvatarHandler) SetAgentAvatarPreset(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	var agent models.Agent
	if err := h.DB.First(&agent, id).Error; err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	url, err := h.setPreset(c)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	h.Avatar.RemoveCustom("agents", uint(id))
	h.DB.Model(&agent).Update("avatar_url", url)
	agent.AvatarURL = &url
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "agent", "ok", "agent.avatar.preset", &me, agent.Name)
	response.OK(c, agentOut(agent, true, h.loadAgentAccessRules(agent.ID)), "头像已更新")
}

func (h *AvatarHandler) DeleteAgentAvatar(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	var agent models.Agent
	if err := h.DB.First(&agent, id).Error; err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	h.Avatar.RemoveCustom("agents", uint(id))
	h.DB.Model(&agent).Update("avatar_url", nil)
	agent.AvatarURL = nil
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "agent", "ok", "agent.avatar.delete", &me, agent.Name)
	response.OK(c, agentOut(agent, true, h.loadAgentAccessRules(agent.ID)), "已恢复默认头像")
}

func (h *AvatarHandler) ListPresets(c *gin.Context) {
	kind := c.Query("kind")
	var items []string
	if kind == "agent" || kind == "agents" {
		items = []string{"agent-01.svg", "agent-02.svg", "agent-03.svg", "agent-04.svg", "agent-05.svg", "agent-06.svg"}
	} else {
		items = []string{"user-01.svg", "user-02.svg", "user-03.svg", "user-04.svg", "user-05.svg", "user-06.svg"}
	}
	out := make([]gin.H, 0, len(items))
	for _, name := range items {
		out = append(out, gin.H{
			"name": name,
			"url":  h.Avatar.PresetURL(name),
		})
	}
	response.OK(c, gin.H{"items": out}, "")
}

func (h *AvatarHandler) saveUpload(c *gin.Context, kind string, id uint) (string, error) {
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		return "", fmt.Errorf("请上传图片文件")
	}
	defer file.Close()
	return h.Avatar.SaveUpload(kind, id, file, header)
}

func (h *AvatarHandler) setPreset(c *gin.Context) (string, error) {
	var req avatarPresetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		return "", fmt.Errorf("请选择头像")
	}
	return h.Avatar.SetPreset(req.Preset)
}

func (h *AvatarHandler) loadAgentAccessRules(agentID uint) []gin.H {
	var rules []models.AgentAccess
	h.DB.Where("agent_id = ?", agentID).Order("id asc").Find(&rules)
	out := make([]gin.H, 0, len(rules))
	for _, r := range rules {
		out = append(out, gin.H{
			"principal_type": r.PrincipalType,
			"principal_id":   strconv.FormatUint(uint64(r.PrincipalID), 10),
		})
	}
	return out
}
