package handlers

import (
	"strconv"
	"time"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type TokenHandler struct {
	DB  *gorm.DB
	PAT *services.PATService
}

type createTokenReq struct {
	Name      string              `json:"name" binding:"required"`
	PermMask  int                 `json:"perm_mask"`
	Scopes    []models.TokenScope `json:"scopes"`
	ExpiresAt *time.Time          `json:"expires_at"`
}

type patchTokenReq struct {
	Name      *string              `json:"name"`
	Enabled   *bool                `json:"enabled"`
	PermMask  *int                 `json:"perm_mask"`
	Scopes    *[]models.TokenScope `json:"scopes"`
	ExpiresAt *time.Time           `json:"expires_at"`
	ClearExp  bool                 `json:"clear_expires_at"`
}

func (h *TokenHandler) ensurePATEnabled(c *gin.Context) bool {
	gw := settings.LoadGateway(h.DB)
	if !gw.PersonalTokensEnabled {
		response.BizFail(c, "个人访问令牌未启用", 403)
		return false
	}
	return true
}

func (h *TokenHandler) List(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	u := middleware.CurrentUser(c)
	rows, err := h.PAT.ListForUser(u.ID)
	if err != nil {
		response.BizFail(c, "加载失败", 500)
		return
	}
	items := make([]map[string]interface{}, 0, len(rows))
	for _, row := range rows {
		items = append(items, services.TokenView(row))
	}
	response.OK(c, gin.H{"items": items}, "")
}

func (h *TokenHandler) PermissionCeiling(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	u := middleware.CurrentUser(c)
	var scopes []models.TokenScope
	maxMask := h.PAT.UserMaxMask(u, scopes)
	mounts := []gin.H{}
	for _, sid := range h.PAT.Perm.AccessibleStorageIDs(u) {
		m := h.PAT.Perm.MountForUser(u, sid)
		root := "/"
		perm := services.PermAll
		if m != nil {
			root = m.RootPath
			perm = m.PermMask
		}
		if !u.IsAdmin() {
			perm = h.PAT.Perm.EffectiveMask(u, sid, root)
		}
		var st models.Storage
		name := ""
		if h.DB.First(&st, sid).Error == nil {
			name = st.Name
		}
		mounts = append(mounts, gin.H{
			"storage_id": sid,
			"name":       name,
			"root_path":  root,
			"perm_mask":  perm,
		})
	}
	response.OK(c, gin.H{
		"max_mask":   maxMask,
		"perm_names": services.PermNames(maxMask),
		"presets":    services.PermissionPresets(),
		"mounts":     mounts,
	}, "")
}

func (h *TokenHandler) Create(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	var req createTokenReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	u := middleware.CurrentUser(c)
	row, raw, err := h.PAT.Create(u, services.CreateTokenInput{
		Name:      req.Name,
		PermMask:  req.PermMask,
		Scopes:    req.Scopes,
		ExpiresAt: req.ExpiresAt,
	})
	if err != nil {
		code := 422
		if err == services.ErrTokenOverPrivileged || err == services.ErrTokenBadScope {
			code = 422
		}
		response.BizFail(c, err.Error(), code)
		return
	}
	services.LogAction(h.DB, c, "audit", "success", "token.create", &u, row.Name)
	view := services.TokenView(*row)
	view["token"] = raw
	response.OK(c, view, "令牌已创建，请立即保存明文（仅显示一次）")
}

func (h *TokenHandler) Patch(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	id := parseUintParam(c, "id")
	if id == 0 {
		response.BizFail(c, "无效 ID", 422)
		return
	}
	var req patchTokenReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	u := middleware.CurrentUser(c)
	in := services.UpdateTokenInput{
		Name:     req.Name,
		Enabled:  req.Enabled,
		PermMask: req.PermMask,
		Scopes:   req.Scopes,
	}
	if req.ClearExp {
		var nilTime *time.Time
		in.ExpiresAt = &nilTime
	} else if req.ExpiresAt != nil {
		t := req.ExpiresAt
		in.ExpiresAt = &t
	}
	row, err := h.PAT.Update(u, id, in)
	if err != nil {
		response.BizFail(c, err.Error(), 422)
		return
	}
	services.LogAction(h.DB, c, "audit", "success", "token.update", &u, row.Name)
	response.OK(c, services.TokenView(*row), "已更新")
}

func (h *TokenHandler) Delete(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	id := parseUintParam(c, "id")
	if id == 0 {
		response.BizFail(c, "无效 ID", 422)
		return
	}
	u := middleware.CurrentUser(c)
	if err := h.PAT.Delete(u.ID, id); err != nil {
		response.BizFail(c, err.Error(), 404)
		return
	}
	services.LogAction(h.DB, c, "audit", "success", "token.delete", &u, "")
	response.OK(c, nil, "已撤销")
}

// AdminCreateForUser 管理员为指定用户（含 guest）代发令牌。
func (h *TokenHandler) AdminCreateForUser(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	uid := parseUintParam(c, "uid")
	if uid == 0 {
		response.BizFail(c, "无效用户", 422)
		return
	}
	var target models.User
	if err := h.DB.First(&target, uid).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	var req createTokenReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	admin := middleware.CurrentUser(c)
	createdBy := admin.ID
	row, raw, err := h.PAT.Create(target, services.CreateTokenInput{
		Name:      req.Name,
		PermMask:  req.PermMask,
		Scopes:    req.Scopes,
		ExpiresAt: req.ExpiresAt,
		CreatedBy: &createdBy,
	})
	if err != nil {
		response.BizFail(c, err.Error(), 422)
		return
	}
	services.LogAction(h.DB, c, "audit", "success", "token.admin_create", &admin, target.Username+":"+row.Name)
	view := services.TokenView(*row)
	view["token"] = raw
	view["user_id"] = target.ID
	view["username"] = target.Username
	response.OK(c, view, "令牌已创建")
}

func (h *TokenHandler) AdminListForUser(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	uid := parseUintParam(c, "uid")
	if uid == 0 {
		response.BizFail(c, "无效用户", 422)
		return
	}
	rows, err := h.PAT.ListForUser(uid)
	if err != nil {
		response.BizFail(c, "加载失败", 500)
		return
	}
	items := make([]map[string]interface{}, 0, len(rows))
	for _, row := range rows {
		items = append(items, services.TokenView(row))
	}
	response.OK(c, gin.H{"items": items}, "")
}

func (h *TokenHandler) AdminDeleteForUser(c *gin.Context) {
	if !h.ensurePATEnabled(c) {
		return
	}
	uid := parseUintParam(c, "uid")
	tid := parseUintParam(c, "id")
	if uid == 0 || tid == 0 {
		response.BizFail(c, "无效 ID", 422)
		return
	}
	if err := h.PAT.Delete(uid, tid); err != nil {
		response.BizFail(c, err.Error(), 404)
		return
	}
	admin := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "success", "token.admin_delete", &admin, "")
	response.OK(c, nil, "已撤销")
}

func parseUintParam(c *gin.Context, name string) uint {
	n, err := strconv.ParseUint(c.Param(name), 10, 64)
	if err != nil {
		return 0
	}
	return uint(n)
}