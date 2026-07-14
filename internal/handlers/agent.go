package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/agent"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/filenext/nextfile/internal/vector"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

type AgentHandler struct {
	DB    *gorm.DB
	Docs  *services.AgentDocumentService
	AIDir *services.AIDirectoryService
	Perm  *services.PermissionService
}

type chatScopeReq struct {
	StorageID string `json:"storage_id"`
	Path      string `json:"path"`
}

type agentChatReq struct {
	Messages     []agent.ChatMessage       `json:"messages" binding:"required"`
	Stream       bool                      `json:"stream"`
	ContextFiles []services.ContextFileRef `json:"context_files"`
	Scope        *chatScopeReq             `json:"scope"`
}

type agentCreateReq struct {
	Slug         string                 `json:"slug" binding:"required"`
	Name         string                 `json:"name" binding:"required"`
	Description  string                 `json:"description"`
	Provider     string                 `json:"provider"`
	BaseURL      string                 `json:"base_url" binding:"required"`
	APIKey       string                 `json:"api_key"`
	Model        string                 `json:"model" binding:"required"`
	SystemPrompt string                 `json:"system_prompt"`
	Config       map[string]interface{} `json:"config"`
	Enabled      *bool                  `json:"enabled"`
	AccessMode   string                 `json:"access_mode"`
	AccessRules  []agentAccessRuleReq   `json:"access_rules"`
	SortOrder    *int                   `json:"sort_order"`
}

type agentUpdateReq struct {
	Slug         *string                `json:"slug"`
	Name         *string                `json:"name"`
	Description  *string                `json:"description"`
	Provider     *string                `json:"provider"`
	BaseURL      *string                `json:"base_url"`
	APIKey       *string                `json:"api_key"`
	Model        *string                `json:"model"`
	SystemPrompt *string                `json:"system_prompt"`
	Config       map[string]interface{} `json:"config"`
	Enabled      *bool                  `json:"enabled"`
	AccessMode   *string                `json:"access_mode"`
	AccessRules  []agentAccessRuleReq   `json:"access_rules"`
	SortOrder    *int                   `json:"sort_order"`
}

type agentAccessRuleReq struct {
	PrincipalType string `json:"principal_type"`
	PrincipalID   uint   `json:"principal_id"`
}

func normalizeSlug(slug string) (string, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if !slugPattern.MatchString(slug) {
		return "", errors.New("标识仅支持小写字母、数字、-、_，且以字母或数字开头")
	}
	return slug, nil
}

func encodeAgentConfig(raw map[string]interface{}) (string, error) {
	cfg := agent.Config{}
	if raw != nil {
		b, _ := json.Marshal(raw)
		_ = json.Unmarshal(b, &cfg)
	}
	return agent.EncodeConfig(cfg)
}

func agentOut(a models.Agent, includeSecret bool, accessRules []gin.H) gin.H {
	cfg := agent.ParseConfig(a.Config)
	accessMode := a.AccessMode
	if accessMode == "" {
		accessMode = "all"
	}
	out := gin.H{
		"id":            strconv.FormatUint(uint64(a.ID), 10),
		"slug":          a.Slug,
		"name":          a.Name,
		"description":   a.Description,
		"provider":      a.Provider,
		"base_url":      a.BaseURL,
		"model":         a.Model,
		"system_prompt": a.SystemPrompt,
		"enabled":       a.IsEnabled(),
		"access_mode":   accessMode,
		"sort_order":    a.SortOrder,
		"avatar_url":    a.AvatarURL,
		"config": gin.H{
			"chat_path":   cfg.ChatPath,
			"temperature": cfg.Temperature,
			"max_tokens":  cfg.MaxTokens,
		},
		"created_at": a.CreatedAt,
		"updated_at": a.UpdatedAt,
	}
	if includeSecret {
		out["api_key"] = a.APIKey
		out["access_rules"] = accessRules
	}
	return out
}

func (h *AgentHandler) loadAccessRules(agentID uint) []gin.H {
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

func normalizeAccessMode(mode string) string {
	mode = strings.TrimSpace(strings.ToLower(mode))
	if mode == "restricted" {
		return "restricted"
	}
	return "all"
}

func (h *AgentHandler) syncAccessRules(agentID uint, mode string, rules []agentAccessRuleReq) error {
	h.DB.Where("agent_id = ?", agentID).Delete(&models.AgentAccess{})
	if mode != "restricted" {
		return nil
	}
	for _, r := range rules {
		pt := strings.TrimSpace(strings.ToLower(r.PrincipalType))
		if pt != "user" && pt != "department" {
			continue
		}
		if r.PrincipalID == 0 {
			continue
		}
		if pt == "user" {
			var u models.User
			if err := h.DB.First(&u, r.PrincipalID).Error; err != nil {
				return errors.New("用户不存在: " + strconv.FormatUint(uint64(r.PrincipalID), 10))
			}
		}
		if pt == "department" {
			var d models.Department
			if err := h.DB.First(&d, r.PrincipalID).Error; err != nil {
				return errors.New("部门不存在: " + strconv.FormatUint(uint64(r.PrincipalID), 10))
			}
		}
		if err := h.DB.Create(&models.AgentAccess{
			AgentID:       agentID,
			PrincipalType: pt,
			PrincipalID:   r.PrincipalID,
		}).Error; err != nil {
			return err
		}
	}
	return nil
}

func (h *AgentHandler) clientFor(a *models.Agent) *agent.Client {
	return agent.NewClient(a.BaseURL, a.APIKey, a.Model, a.SystemPrompt, a.Config)
}

func (h *AgentHandler) loadByID(id uint) (*models.Agent, error) {
	var item models.Agent
	if err := h.DB.First(&item, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, gorm.ErrRecordNotFound
		}
		return nil, err
	}
	return &item, nil
}

func (h *AgentHandler) loadByParam(c *gin.Context) (*models.Agent, error) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		return nil, gorm.ErrRecordNotFound
	}
	return h.loadByID(uint(id))
}

func (h *AgentHandler) List(c *gin.Context) {
	user := middleware.CurrentUser(c)
	q := h.DB.Model(&models.Agent{})
	if !user.IsAdmin() {
		q = q.Where("enabled = ?", 1)
	}
	if c.Query("all") == "1" {
		var items []models.Agent
		q.Order("sort_order asc, id asc").Find(&items)
		items = services.FilterAccessibleAgents(h.DB, user, items)
		out := make([]gin.H, 0, len(items))
		for _, item := range items {
			rules := []gin.H{}
			if user.IsAdmin() {
				rules = h.loadAccessRules(item.ID)
			}
			out = append(out, agentOut(item, user.IsAdmin(), rules))
		}
		response.OK(c, services.PaginateResult(out, int64(len(items)), 1, len(items)), "")
		return
	}
	page, pageSize := services.ParsePagination(c, h.DB)
	if user.IsAdmin() {
		var total int64
		q.Count(&total)
		var items []models.Agent
		q.Order("sort_order asc, id asc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
		out := make([]gin.H, 0, len(items))
		for _, item := range items {
			out = append(out, agentOut(item, true, h.loadAccessRules(item.ID)))
		}
		response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
		return
	}
	var items []models.Agent
	q.Order("sort_order asc, id asc").Find(&items)
	items = services.FilterAccessibleAgents(h.DB, user, items)
	total := int64(len(items))
	start := (page - 1) * pageSize
	if start > len(items) {
		start = len(items)
	}
	end := start + pageSize
	if end > len(items) {
		end = len(items)
	}
	slice := items[start:end]
	out := make([]gin.H, 0, len(slice))
	for _, item := range slice {
		out = append(out, agentOut(item, false, nil))
	}
	response.OK(c, services.PaginateResult(out, total, page, pageSize), "")
}

func (h *AgentHandler) Get(c *gin.Context) {
	item, err := h.loadByParam(c)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	user := middleware.CurrentUser(c)
	if !user.IsAdmin() && !item.IsEnabled() {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	if !services.CanAccessAgent(h.DB, user, item) {
		response.BizFail(c, "无权访问该智能体", 403)
		return
	}
	rules := []gin.H{}
	if user.IsAdmin() {
		rules = h.loadAccessRules(item.ID)
	}
	response.OK(c, agentOut(*item, user.IsAdmin(), rules), "")
}

func (h *AgentHandler) Create(c *gin.Context) {
	var req agentCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	slug, err := normalizeSlug(req.Slug)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	var exists int64
	h.DB.Model(&models.Agent{}).Where("slug = ?", slug).Count(&exists)
	if exists > 0 {
		response.BizFail(c, "标识已存在", 409)
		return
	}
	configJSON, err := encodeAgentConfig(req.Config)
	if err != nil {
		response.BizFail(c, "配置无效", 400)
		return
	}
	provider := strings.TrimSpace(req.Provider)
	if provider == "" {
		provider = "openai_compatible"
	}
	enabled := 1
	if req.Enabled != nil && !*req.Enabled {
		enabled = 0
	}
	sortOrder := 0
	if req.SortOrder != nil {
		sortOrder = *req.SortOrder
	}
	accessMode := normalizeAccessMode(req.AccessMode)
	item := models.Agent{
		Slug:         slug,
		Name:         strings.TrimSpace(req.Name),
		Description:  req.Description,
		Provider:     provider,
		BaseURL:      strings.TrimRight(strings.TrimSpace(req.BaseURL), "/"),
		APIKey:       req.APIKey,
		Model:        strings.TrimSpace(req.Model),
		SystemPrompt: req.SystemPrompt,
		Config:       configJSON,
		Enabled:      enabled,
		AccessMode:   accessMode,
		SortOrder:    sortOrder,
	}
	if err := h.DB.Create(&item).Error; err != nil {
		response.BizFail(c, "创建失败", 500)
		return
	}
	if err := h.syncAccessRules(item.ID, accessMode, req.AccessRules); err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "agent", "ok", "agent.create", &user, item.Name)
	response.OK(c, agentOut(item, true, h.loadAccessRules(item.ID)), "已创建")
}

func (h *AgentHandler) Update(c *gin.Context) {
	item, err := h.loadByParam(c)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	var req agentUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if req.Slug != nil {
		slug, err := normalizeSlug(*req.Slug)
		if err != nil {
			response.BizFail(c, err.Error(), 400)
			return
		}
		var exists int64
		h.DB.Model(&models.Agent{}).Where("slug = ? AND id <> ?", slug, item.ID).Count(&exists)
		if exists > 0 {
			response.BizFail(c, "标识已存在", 409)
			return
		}
		item.Slug = slug
	}
	if req.Name != nil {
		item.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		item.Description = *req.Description
	}
	if req.Provider != nil {
		item.Provider = strings.TrimSpace(*req.Provider)
	}
	if req.BaseURL != nil {
		item.BaseURL = strings.TrimRight(strings.TrimSpace(*req.BaseURL), "/")
	}
	if req.APIKey != nil {
		item.APIKey = *req.APIKey
	}
	if req.Model != nil {
		item.Model = strings.TrimSpace(*req.Model)
	}
	if req.SystemPrompt != nil {
		item.SystemPrompt = *req.SystemPrompt
	}
	if req.Enabled != nil {
		if *req.Enabled {
			item.Enabled = 1
		} else {
			item.Enabled = 0
		}
	}
	if req.SortOrder != nil {
		item.SortOrder = *req.SortOrder
	}
	if req.AccessMode != nil {
		item.AccessMode = normalizeAccessMode(*req.AccessMode)
	}
	if req.Config != nil {
		configJSON, err := encodeAgentConfig(req.Config)
		if err != nil {
			response.BizFail(c, "配置无效", 400)
			return
		}
		item.Config = configJSON
	}
	if err := h.DB.Save(item).Error; err != nil {
		response.BizFail(c, "保存失败", 500)
		return
	}
	if req.AccessMode != nil || req.AccessRules != nil {
		rules := req.AccessRules
		if rules == nil {
			rules = []agentAccessRuleReq{}
		}
		if err := h.syncAccessRules(item.ID, item.AccessMode, rules); err != nil {
			response.BizFail(c, err.Error(), 400)
			return
		}
	}
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "agent", "ok", "agent.update", &user, item.Name)
	response.OK(c, agentOut(*item, true, h.loadAccessRules(item.ID)), "已保存")
}

func (h *AgentHandler) Delete(c *gin.Context) {
	item, err := h.loadByParam(c)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	if err := h.DB.Delete(item).Error; err != nil {
		response.BizFail(c, "删除失败", 500)
		return
	}
	h.DB.Where("agent_id = ?", item.ID).Delete(&models.AgentAccess{})
	user := middleware.CurrentUser(c)
	services.LogAction(h.DB, c, "agent", "ok", "agent.delete", &user, item.Name)
	response.OK(c, nil, "已删除")
}

func (h *AgentHandler) Test(c *gin.Context) {
	item, err := h.loadByParam(c)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	if err := h.clientFor(item).Test(); err != nil {
		response.BizFail(c, "连接失败: "+err.Error(), 400)
		return
	}
	response.OK(c, gin.H{"ok": true}, "连接正常")
}

func (h *AgentHandler) Chat(c *gin.Context) {
	item, err := h.loadByParam(c)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	if !item.IsEnabled() {
		response.BizFail(c, "智能体未启用", 400)
		return
	}
	user := middleware.CurrentUser(c)
	if !services.CanAccessAgent(h.DB, user, item) {
		response.BizFail(c, "无权访问该智能体", 403)
		return
	}
	var req agentChatReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BizFail(c, "参数错误", 400)
		return
	}
	if len(req.Messages) == 0 {
		response.BizFail(c, "消息不能为空", 400)
		return
	}
	messages, fileNames, matches, err := h.buildChatMessages(&user, item, req.Messages, req.ContextFiles, req.Scope)
	if err != nil {
		response.BizFail(c, err.Error(), 400)
		return
	}
	stream := req.Stream || c.Query("stream") == "1" || strings.Contains(c.GetHeader("Accept"), "text/event-stream")
	client := h.clientFor(item)
	if stream {
		h.chatStream(c, client, item, user, messages, fileNames, matches)
		return
	}
	content, model, err := client.Chat(messages)
	if err != nil {
		response.BizFail(c, "对话失败: "+err.Error(), 400)
		return
	}
	services.LogAction(h.DB, c, "agent", "ok", "agent.chat", &user, item.Name)
	response.OK(c, gin.H{
		"content":    content,
		"model":      model,
		"role":       "assistant",
		"files_used": fileNames,
		"matches":    matches,
	}, "")
}

func (h *AgentHandler) buildChatMessages(user *models.User, agentItem *models.Agent, messages []agent.ChatMessage, refs []services.ContextFileRef, scope *chatScopeReq) ([]agent.ChatMessage, []string, []services.DocTextMatch, error) {
	var allDocs []models.AgentDocument
	names := make([]string, 0)
	var matches []services.DocTextMatch
	var dirListing string
	var chunkPrompt string

	if scope != nil && scope.StorageID != "" && h.Docs != nil && h.AIDir != nil {
		sid, err := strconv.ParseUint(scope.StorageID, 10, 64)
		if err != nil {
			return nil, nil, nil, errors.New("无效的 storage_id")
		}
		dirPath := scope.Path
		if dirPath == "" {
			dirPath = "/"
		}
		if !h.AIDir.CanUseAI(*user, uint(sid), dirPath) {
			return nil, nil, nil, errors.New("当前目录未启用 AI 问答或无权访问")
		}
		if listing, err := h.buildScopeDirListing(*user, uint(sid), dirPath); err == nil {
			dirListing = listing
		}
		userQuery := lastUserMessageContent(messages)
		if h.Docs.Indexer != nil && h.Docs.Indexer.Enabled() && userQuery != "" {
			chunks, err := h.Docs.Indexer.SearchInScope(context.Background(), uint(sid), dirPath, userQuery, 0)
			if err == nil && len(chunks) > 0 {
				filtered := filterChunksByACL(h.Perm, *user, uint(sid), chunks)
				if len(filtered) > 0 {
					chunkPrompt = vector.BuildChunkContextPrompt(filtered)
					for _, c := range filtered {
						names = append(names, filepathBase(c.Path))
					}
				}
			}
		}
		if chunkPrompt == "" {
			scopeDocs, err := h.Docs.ListInScope(uint(sid), dirPath)
			if err != nil {
				return nil, nil, nil, err
			}
			for _, d := range scopeDocs {
				if d.Path == "" || h.Perm.Can(*user, uint(sid), d.Path, services.PermRead) {
					allDocs = append(allDocs, d)
					names = append(names, d.Filename)
				}
			}
		}
	}

	if h.Docs != nil && len(refs) > 0 {
		refDocs, _, err := h.Docs.ResolveContext(user.ID, refs)
		if err != nil {
			return nil, nil, nil, err
		}
		seen := map[uint]bool{}
		for _, d := range allDocs {
			seen[d.ID] = true
		}
		for _, d := range refDocs {
			if !seen[d.ID] {
				allDocs = append(allDocs, d)
				names = append(names, d.Filename)
			}
		}
	}

	// Search directory docs using OCR text from image attachments
	for _, ref := range refs {
		if ref.FileID == "" {
			continue
		}
		id, err := strconv.ParseUint(ref.FileID, 10, 64)
		if err != nil {
			continue
		}
		doc, err := h.Docs.GetForUser(user.ID, uint(id))
		if err != nil || doc.Content == "" {
			continue
		}
		if isImageFilename(doc.Filename) && len(allDocs) > 0 {
			imgMatches := services.SearchTextInDocs(allDocs, doc.Content)
			matches = append(matches, imgMatches...)
		}
	}

	ctxParts := make([]string, 0, 3)
	if dirListing != "" {
		ctxParts = append(ctxParts, dirListing)
	}
	if chunkPrompt != "" {
		ctxParts = append(ctxParts, chunkPrompt)
	} else if len(allDocs) > 0 {
		ctxParts = append(ctxParts, services.BuildFileContextPrompt(allDocs))
	}
	if loc := services.BuildLocationPrompt(matches); loc != "" {
		ctxParts = append(ctxParts, loc)
	}
	if len(ctxParts) == 0 {
		return messages, names, matches, nil
	}
	ctxPrompt := strings.Join(ctxParts, "\n")
	out := make([]agent.ChatMessage, len(messages))
	copy(out, messages)
	for i := len(out) - 1; i >= 0; i-- {
		if out[i].Role == "user" {
			out[i].Content = ctxPrompt + "\n\n用户问题：\n" + out[i].Content
			break
		}
	}
	return out, names, matches, nil
}

func (h *AgentHandler) buildScopeDirListing(user models.User, storageID uint, dirPath string) (string, error) {
	if h.Docs == nil || h.Docs.Manager == nil {
		return "", errors.New("存储未配置")
	}
	st, err := h.Docs.Manager.GetStorage(storageID)
	if err != nil {
		return "", err
	}
	driver, err := h.Docs.Manager.DriverFor(st)
	if err != nil {
		return "", err
	}
	items, err := driver.List(storage.NormalizeVirtual(dirPath))
	if err != nil {
		return "", err
	}
	if h.Perm != nil {
		items = h.Perm.FilterVisibleItems(user, storageID, dirPath, items)
	}
	return services.BuildDirListingPrompt(dirPath, items), nil
}

func lastUserMessageContent(messages []agent.ChatMessage) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == "user" {
			return strings.TrimSpace(messages[i].Content)
		}
	}
	return ""
}

func filterChunksByACL(perm *services.PermissionService, user models.User, storageID uint, chunks []models.DocumentChunk) []models.DocumentChunk {
	if perm == nil {
		return chunks
	}
	out := make([]models.DocumentChunk, 0, len(chunks))
	seen := map[string]bool{}
	for _, c := range chunks {
		if c.Path == "" || !perm.Can(user, storageID, c.Path, services.PermRead) {
			continue
		}
		key := c.Path + ":" + strconv.Itoa(c.ChunkIndex)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

func filepathBase(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || path == "/" {
		return path
	}
	if i := strings.LastIndex(path, "/"); i >= 0 && i < len(path)-1 {
		return path[i+1:]
	}
	return path
}

func isImageFilename(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".png") || strings.HasSuffix(lower, ".jpg") ||
		strings.HasSuffix(lower, ".jpeg") || strings.HasSuffix(lower, ".webp") ||
		strings.HasSuffix(lower, ".gif") || strings.HasSuffix(lower, ".bmp")
}

func (h *AgentHandler) chatStream(c *gin.Context, client *agent.Client, item *models.Agent, user models.User, messages []agent.ChatMessage, fileNames []string, matches []services.DocTextMatch) {
	c.Header("Content-Type", "text/event-stream; charset=utf-8")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		writeSSE(c, map[string]interface{}{"type": "error", "message": "不支持流式响应"})
		return
	}

	writeEvent := func(payload map[string]interface{}) {
		writeSSE(c, payload)
		flusher.Flush()
	}

	if len(fileNames) > 0 {
		writeEvent(map[string]interface{}{"type": "files_used", "files": fileNames})
	}
	if len(matches) > 0 {
		writeEvent(map[string]interface{}{"type": "matches", "matches": matches})
	}

	full, model, err := client.ChatStream(messages, func(token string) error {
		writeEvent(map[string]interface{}{"type": "token", "content": token})
		return nil
	})
	if err != nil {
		writeEvent(map[string]interface{}{"type": "error", "message": err.Error()})
		return
	}
	services.LogAction(h.DB, c, "agent", "ok", "agent.chat", &user, item.Name)
	writeEvent(map[string]interface{}{
		"type":       "done",
		"content":    full,
		"model":      model,
		"role":       "assistant",
		"files_used": fileNames,
		"matches":    matches,
	})
}

func writeSSE(c *gin.Context, payload map[string]interface{}) {
	raw, _ := json.Marshal(payload)
	fmt.Fprintf(c.Writer, "data: %s\n\n", raw)
}

func (h *AgentHandler) UploadFile(c *gin.Context) {
	item, err := h.loadByParam(c)
	if err != nil {
		response.BizFail(c, "智能体不存在", 404)
		return
	}
	if !item.IsEnabled() {
		response.BizFail(c, "智能体未启用", 400)
		return
	}
	user := middleware.CurrentUser(c)
	if !services.CanAccessAgent(h.DB, user, item) {
		response.BizFail(c, "无权访问该智能体", 403)
		return
	}
	if h.Docs == nil {
		response.BizFail(c, "文档服务未配置", 500)
		return
	}
	file, err := c.FormFile("file")
	if err != nil {
		response.BizFail(c, "缺少上传文件", 400)
		return
	}
	if file.Size > 20*1024*1024 {
		response.BizFail(c, "文件不能超过 20MB", 400)
		return
	}
	f, err := file.Open()
	if err != nil {
		response.BizFail(c, "读取文件失败", 400)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		response.BizFail(c, "读取文件失败", 400)
		return
	}
	var doc *models.AgentDocument
	if isImageFilename(file.Filename) {
		client := h.clientFor(item)
		mime := file.Header.Get("Content-Type")
		text, ocrErr := client.ExtractTextFromImage(data, mime)
		status := "ready"
		errMsg := ""
		if ocrErr != nil {
			status = "failed"
			errMsg = ocrErr.Error()
			text = ""
		}
		doc, err = h.Docs.IndexUploadWithContent(user.ID, item.ID, file.Filename, data, text, status, errMsg)
	} else {
		doc, err = h.Docs.IndexUpload(user.ID, item.ID, file.Filename, data)
	}
	if err != nil {
		response.BizFail(c, "解析失败: "+err.Error(), 400)
		return
	}
	services.LogAction(h.DB, c, "agent", "ok", "agent.file.upload", &user, file.Filename)
	msg := "解析失败"
	if doc.Status == "ready" {
		if isImageFilename(file.Filename) {
			msg = "图片文字识别完成"
		} else {
			msg = "解析完成"
		}
	}
	response.OK(c, services.DocumentOut(*doc), msg)
}
