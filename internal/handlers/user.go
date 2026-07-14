package handlers

import (
	"strconv"

	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type UserHandler struct {
	DB        *gorm.DB
	Provision *services.UserProvisionService
}

type userCreateReq struct {
	Username     string  `json:"username" binding:"required,min=3,max=64"`
	Password     string  `json:"password" binding:"required,min=5,max=128"`
	Role         string  `json:"role"`
	RealName     *string `json:"real_name"`
	DepartmentID *uint   `json:"department_id"`
	Timezone     string  `json:"timezone"`
}

type userUpdateReq struct {
	Username     *string `json:"username"`
	Role         *string `json:"role"`
	RealName     *string `json:"real_name"`
	DepartmentID *uint   `json:"department_id"`
	NewPassword  *string `json:"new_password"`
	Timezone     *string `json:"timezone"`
}

type disabledReq struct {
	Disabled bool `json:"disabled"`
}

type resetPasswordReq struct {
	NewPassword string `json:"new_password" binding:"required,min=5"`
}

func userOut(db *gorm.DB, u models.User) gin.H {
	out := gin.H{
		"id":            u.ID,
		"username":      u.Username,
		"role":          u.Role,
		"disabled":      u.Disabled,
		"real_name":     u.RealName,
		"department_id": u.DepartmentID,
		"timezone":      u.Timezone,
		"avatar_url":    u.AvatarURL,
		"created_at":    u.CreatedAt,
		"is_system":     u.IsSystemUser(),
	}
	if u.DepartmentID != nil {
		var dept models.Department
		if err := db.First(&dept, *u.DepartmentID).Error; err == nil {
			out["department_name"] = dept.Name
		}
	}
	return out
}

func validAssignableRole(role string) bool {
	return role == models.RoleUser || role == models.RoleAdmin
}

func (h *UserHandler) List(c *gin.Context) {
	page, pageSize := services.ParsePagination(c, h.DB)
	keyword := c.Query("keyword")
	q := h.DB.Model(&models.User{})
	if keyword != "" {
		like := "%" + keyword + "%"
		q = q.Where("username LIKE ? OR real_name LIKE ?", like, like)
	}
	var total int64
	q.Count(&total)
	var items []models.User
	q.Order("id desc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, u := range items {
		out = append(out, userOut(h.DB, u))
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}

func (h *UserHandler) Create(c *gin.Context) {
	var req userCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	if models.IsSystemUsername(req.Username) {
		response.BizFail(c, "系统用户名不可使用", 400)
		return
	}
	role := req.Role
	if role == "" {
		role = models.RoleUser
	}
	if !validAssignableRole(role) {
		response.BizFail(c, "role 须为 admin 或 user", 400)
		return
	}
	tz := req.Timezone
	if tz == "" {
		tz = "UTC"
	}
	hash, ntlm, err := security.HashPasswordPair(req.Password)
	if err != nil {
		response.BizFail(c, "密码处理失败", 500)
		return
	}
	u := models.User{Username: req.Username, PasswordHash: hash, NTLMHash: ntlm, Role: role, RealName: req.RealName, DepartmentID: req.DepartmentID, Timezone: tz}
	if req.DepartmentID != nil {
		var dept models.Department
		if err := h.DB.First(&dept, *req.DepartmentID).Error; err != nil {
			response.BizFail(c, "部门不存在", 400)
			return
		}
	}
	if err := h.DB.Create(&u).Error; err != nil {
		response.BizFail(c, "用户名已存在", 400)
		return
	}
	if h.Provision != nil {
		_ = h.Provision.ProvisionUser(u)
	}
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "success", "user.create", &me, "创建用户 "+u.Username+" role="+role)
	response.OK(c, userOut(h.DB, u), "创建成功")
}

func (h *UserHandler) Update(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("uid"))
	var u models.User
	if err := h.DB.First(&u, id).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	var req userUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	if u.IsSystemUser() && req.Role != nil && *req.Role != u.Role {
		response.BizFail(c, "系统用户不允许修改角色", 403)
		return
	}
	if u.IsSystemUser() && req.Username != nil && *req.Username != u.Username {
		response.BizFail(c, "系统用户不允许修改用户名", 403)
		return
	}
	updates := map[string]interface{}{}
	if req.Username != nil {
		if models.IsSystemUsername(*req.Username) && *req.Username != u.Username {
			response.BizFail(c, "系统用户名不可使用", 400)
			return
		}
		updates["username"] = *req.Username
	}
	if req.Role != nil {
		if !validAssignableRole(*req.Role) {
			response.BizFail(c, "role 须为 admin 或 user", 400)
			return
		}
		updates["role"] = *req.Role
	}
	if req.RealName != nil {
		updates["real_name"] = req.RealName
	}
	if req.DepartmentID != nil {
		if *req.DepartmentID != 0 {
			var dept models.Department
			if err := h.DB.First(&dept, *req.DepartmentID).Error; err != nil {
				response.BizFail(c, "部门不存在", 400)
				return
			}
		}
		updates["department_id"] = req.DepartmentID
	}
	if req.Timezone != nil {
		updates["timezone"] = *req.Timezone
	}
	if req.NewPassword != nil {
		hash, ntlm, err := security.HashPasswordPair(*req.NewPassword)
		if err != nil {
			response.BizFail(c, "密码处理失败", 500)
			return
		}
		updates["password_hash"] = hash
		updates["ntlm_hash"] = ntlm
	}
	if len(updates) > 0 {
		h.DB.Model(&u).Updates(updates)
		h.DB.First(&u, u.ID)
	}
	me := middleware.CurrentUser(c)
	remark := "更新用户 " + u.Username
	if req.Role != nil {
		remark += " role=" + *req.Role
	}
	if req.NewPassword != nil {
		remark += " password_changed"
	}
	services.LogAction(h.DB, c, "audit", "success", "user.update", &me, remark)
	response.OK(c, userOut(h.DB, u), "更新成功")
}

func (h *UserHandler) SetDisabled(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("uid"))
	var req disabledReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	disabled := 0
	if req.Disabled {
		disabled = 1
	}
	var u models.User
	if err := h.DB.First(&u, id).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	if u.IsSystemUser() {
		response.BizFail(c, "系统用户不允许禁用", 403)
		return
	}
	h.DB.Model(&u).Update("disabled", disabled)
	u.Disabled = disabled
	me := middleware.CurrentUser(c)
	action := "user.enabled"
	if req.Disabled {
		action = "user.disabled"
	}
	services.LogAction(h.DB, c, "audit", "success", action, &me, u.Username)
	response.OK(c, userOut(h.DB, u), "已更新")
}

func (h *UserHandler) Delete(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("uid"))
	me := middleware.CurrentUser(c)
	if uint(id) == me.ID {
		response.BizFail(c, "不能删除自己", 400)
		return
	}
	var u models.User
	if err := h.DB.First(&u, id).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	if u.IsSystemUser() {
		response.BizFail(c, "系统用户不允许删除", 403)
		return
	}
	h.DB.Delete(&u)
	services.LogAction(h.DB, c, "audit", "success", "user.delete", &me, u.Username)
	response.OK(c, nil, "已删除")
}

func (h *UserHandler) ResetPassword(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("uid"))
	var req resetPasswordReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 422)
		return
	}
	var u models.User
	if err := h.DB.First(&u, id).Error; err != nil {
		response.BizFail(c, "用户不存在", 404)
		return
	}
	hash, ntlm, err := security.HashPasswordPair(req.NewPassword)
	if err != nil {
		response.BizFail(c, "密码处理失败", 500)
		return
	}
	h.DB.Model(&u).Updates(map[string]interface{}{"password_hash": hash, "ntlm_hash": ntlm})
	me := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "audit", "success", "user.reset_password", &me, u.Username)
	response.OK(c, nil, "密码已重置")
}
