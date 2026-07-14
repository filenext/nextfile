package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type StorageCloudOAuthHandler struct {
	DB      *gorm.DB
	Cfg     *config.Config
	CloudOAuth *services.CloudOAuthService
}

func (h *StorageCloudOAuthHandler) cloudOAuthBaseURL(c *gin.Context) string {
	if v := strings.TrimSpace(h.Cfg.PublicBaseURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	return publicBaseURL(c)
}

func (h *StorageCloudOAuthHandler) cloudOAuthBaseURLSource(c *gin.Context) string {
	if strings.TrimSpace(h.Cfg.PublicBaseURL) != "" {
		return "public_base_url"
	}
	if c.GetHeader("X-Forwarded-Host") != "" {
		return "x_forwarded_host"
	}
	return "request_host"
}

// CallbackURLPreview 返回当前请求下将使用的 OAuth 回调地址（供管理页展示与复制）。
func (h *StorageCloudOAuthHandler) CallbackURLPreview(c *gin.Context) {
	platform := strings.TrimSpace(c.Query("platform"))
	if platform == "" {
		response.BizFail(c, "缺少 platform 参数", 400)
		return
	}
	baseURL := h.cloudOAuthBaseURL(c)
	redirectURI := services.CloudOAuthRedirectURI(baseURL, platform)
	response.OK(c, gin.H{
		"redirect_uri":      redirectURI,
		"public_base_url":   h.Cfg.PublicBaseURL,
		"base_url_source":   h.cloudOAuthBaseURLSource(c),
		"request_host":      c.Request.Host,
		"forwarded_host":    strings.TrimSpace(strings.Split(c.GetHeader("X-Forwarded-Host"), ",")[0]),
	}, "")
}

func (h *StorageCloudOAuthHandler) resolveStorageAuthURL(c *gin.Context, idStr string) (authURL, redirectURI string, code int, msg string) {
	id, err := services.StorageIDFromParam(idStr)
	if err != nil {
		return "", "", 400, "无效 ID"
	}
	var storage models.Storage
	if err := h.DB.First(&storage, id).Error; err != nil {
		return "", "", 404, "存储源不存在"
	}
	platform, ok := services.CloudPlatformForDriver(storage.Driver)
	if !ok {
		return "", "", 400, "该存储驱动不支持云盘 OAuth 授权"
	}
	baseURL := h.cloudOAuthBaseURL(c)
	redirectURI = services.CloudOAuthRedirectURI(baseURL, platform)
	url, err := h.CloudOAuth.BuildAuthURL(id, platform, redirectURI, h.Cfg.SecretKey)
	if err != nil {
		return "", redirectURI, 400, err.Error()
	}
	return url, redirectURI, 0, ""
}

// AuthURL 返回云厂商授权页 URL（需管理员 Bearer 鉴权；供 SPA 先请求再跳转）。
func (h *StorageCloudOAuthHandler) AuthURL(c *gin.Context) {
	url, redirectURI, code, msg := h.resolveStorageAuthURL(c, c.Param("id"))
	if code != 0 {
		response.BizFail(c, msg, code)
		return
	}
	response.OK(c, gin.H{"url": url, "redirect_uri": redirectURI}, "")
}

// Start 浏览器直接跳转入口；支持 ?token= JWT（ExtractToken），仍建议使用 AuthURL。
func (h *StorageCloudOAuthHandler) Start(c *gin.Context) {
	url, _, code, msg := h.resolveStorageAuthURL(c, c.Param("id"))
	if code != 0 {
		response.BizFail(c, msg, code)
		return
	}
	c.Redirect(http.StatusFound, url)
}

func (h *StorageCloudOAuthHandler) Callback(c *gin.Context) {
	platform := c.Param("platform")
	st, err := h.CloudOAuth.ParseState(c.Query("state"), h.Cfg.SecretKey)
	if err != nil || st.Platform != platform {
		c.Redirect(http.StatusFound, fmt.Sprintf("/admin/storages?tab=cloud&platform=%s&cloud_oauth=error", platform))
		return
	}
	code := c.Query("code")
	if code == "" {
		c.Redirect(http.StatusFound, fmt.Sprintf("/admin/storages?tab=cloud&platform=%s&cloud_oauth=denied", platform))
		return
	}
	baseURL := h.cloudOAuthBaseURL(c)
	redirectURI := services.CloudOAuthRedirectURI(baseURL, platform)
	if err := h.CloudOAuth.ExchangeAndSave(st.StorageID, platform, redirectURI, code); err != nil {
		c.Redirect(http.StatusFound, fmt.Sprintf("/admin/storages?tab=cloud&platform=%s&cloud_oauth=error&storage_id=%d", platform, st.StorageID))
		return
	}
	services.LogSystem(h.DB, "audit", "success", "storage.oauth.authorize",
		fmt.Sprintf("storage_id=%d platform=%s", st.StorageID, platform))
	c.Redirect(http.StatusFound, fmt.Sprintf("/admin/storages?tab=cloud&platform=%s&cloud_oauth=ok&storage_id=%d", platform, st.StorageID))
}

type StorageSyncHandler struct {
	DB     *gorm.DB
	Engine *services.StorageSyncEngine
}

type storageSyncCreateReq struct {
	Name                    string `json:"name" binding:"required"`
	SourceStorageID         uint   `json:"source_storage_id" binding:"required"`
	DestStorageID           uint   `json:"dest_storage_id" binding:"required"`
	SourcePath              string `json:"source_path"`
	DestPath                string `json:"dest_path"`
	Mode                    string `json:"mode"`
	ScheduleIntervalMinutes *int   `json:"schedule_interval_minutes"`
	Remark                  string `json:"remark"`
	Enabled                 *bool  `json:"enabled"`
}

type storageSyncUpdateReq struct {
	Name                    *string `json:"name"`
	SourceStorageID         *uint   `json:"source_storage_id"`
	DestStorageID           *uint   `json:"dest_storage_id"`
	SourcePath              *string `json:"source_path"`
	DestPath                *string `json:"dest_path"`
	Mode                    *string `json:"mode"`
	ScheduleIntervalMinutes *int    `json:"schedule_interval_minutes"`
	Remark                  *string `json:"remark"`
	Enabled                 *bool   `json:"enabled"`
}

func storageSyncOut(item models.StorageSync) gin.H {
	out := gin.H{
		"id":                        strconv.FormatUint(uint64(item.ID), 10),
		"name":                      item.Name,
		"enabled":                   item.IsEnabled(),
		"source_storage_id":         strconv.FormatUint(uint64(item.SourceStorageID), 10),
		"dest_storage_id":           strconv.FormatUint(uint64(item.DestStorageID), 10),
		"source_path":               item.SourcePath,
		"dest_path":                 item.DestPath,
		"mode":                      item.Mode,
		"schedule_interval_minutes": item.ScheduleIntervalMinutes,
		"running":                   item.Running != 0,
		"remark":                    item.Remark,
		"last_run_at":               item.LastRunAt,
		"last_status":               item.LastStatus,
		"last_error":                item.LastError,
		"created_at":                item.CreatedAt,
		"updated_at":                item.UpdatedAt,
	}
	if item.LastStats != "" {
		var stats services.SyncStats
		if json.Unmarshal([]byte(item.LastStats), &stats) == nil {
			out["last_stats"] = stats
		}
	}
	return out
}

func normalizeSyncPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func (h *StorageSyncHandler) List(c *gin.Context) {
	var items []models.StorageSync
	h.DB.Order("id asc").Find(&items)
	out := make([]gin.H, 0, len(items))
	for _, item := range items {
		out = append(out, storageSyncOut(item))
	}
	response.OK(c, out, "")
}

func (h *StorageSyncHandler) Create(c *gin.Context) {
	var req storageSyncCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if req.SourceStorageID == req.DestStorageID {
		response.BizFail(c, "源与目标存储源不能相同", 400)
		return
	}
	mode := req.Mode
	if mode == "" {
		mode = "mirror"
	}
	enabled := 1
	if req.Enabled != nil && !*req.Enabled {
		enabled = 0
	}
	item := models.StorageSync{
		Name:                    req.Name,
		Enabled:                 enabled,
		SourceStorageID:         req.SourceStorageID,
		DestStorageID:           req.DestStorageID,
		SourcePath:              normalizeSyncPath(req.SourcePath),
		DestPath:                normalizeSyncPath(req.DestPath),
		Mode:                    mode,
		ScheduleIntervalMinutes: scheduleIntervalMinutes(req.ScheduleIntervalMinutes),
		Remark:                  req.Remark,
	}
	if err := h.DB.Create(&item).Error; err != nil {
		response.BizFail(c, "创建失败", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "sync", "ok", "storage_sync.create", &user, item.Name)
	response.OK(c, storageSyncOut(item), "已创建")
}

func (h *StorageSyncHandler) Update(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var item models.StorageSync
	if err := h.DB.First(&item, id).Error; err != nil {
		response.BizFail(c, "同步任务不存在", 404)
		return
	}
	var req storageSyncUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if req.Name != nil {
		item.Name = *req.Name
	}
	if req.SourceStorageID != nil {
		item.SourceStorageID = *req.SourceStorageID
	}
	if req.DestStorageID != nil {
		item.DestStorageID = *req.DestStorageID
	}
	if req.SourcePath != nil {
		item.SourcePath = normalizeSyncPath(*req.SourcePath)
	}
	if req.DestPath != nil {
		item.DestPath = normalizeSyncPath(*req.DestPath)
	}
	if req.Mode != nil {
		item.Mode = *req.Mode
	}
	if req.ScheduleIntervalMinutes != nil {
		item.ScheduleIntervalMinutes = scheduleIntervalMinutes(req.ScheduleIntervalMinutes)
	}
	if req.Remark != nil {
		item.Remark = *req.Remark
	}
	if req.Enabled != nil {
		if *req.Enabled {
			item.Enabled = 1
		} else {
			item.Enabled = 0
		}
	}
	if item.SourceStorageID == item.DestStorageID {
		response.BizFail(c, "源与目标存储源不能相同", 400)
		return
	}
	if err := h.DB.Save(&item).Error; err != nil {
		response.BizFail(c, "保存失败", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "sync", "ok", "storage_sync.update", &user, item.Name)
	response.OK(c, storageSyncOut(item), "已保存")
}

func (h *StorageSyncHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var item models.StorageSync
	if err := h.DB.First(&item, id).Error; err != nil {
		response.BizFail(c, "同步任务不存在", 404)
		return
	}
	h.DB.Delete(&item)
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "sync", "ok", "storage_sync.delete", &user, item.Name)
	response.OK(c, nil, "已删除")
}

func scheduleIntervalMinutes(v *int) int {
	if v == nil || *v < 0 {
		return 0
	}
	return *v
}

func (h *StorageSyncHandler) Run(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.BizFail(c, "无效 ID", 400)
		return
	}
	var item models.StorageSync
	if err := h.DB.First(&item, id).Error; err != nil {
		response.BizFail(c, "同步任务不存在", 404)
		return
	}
	if h.Engine == nil {
		response.BizFail(c, "同步引擎未初始化", 500)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "sync", "ok", "storage_sync.run.trigger", &user,
		fmt.Sprintf("手动触发：%s", item.Name))
	go func(taskID uint) {
		if err := h.Engine.RunTask(taskID, "manual"); err != nil {
			fmt.Printf("storage sync %d: %v\n", taskID, err)
		}
	}(item.ID)
	response.OK(c, storageSyncOut(item), "同步任务已开始")
}
