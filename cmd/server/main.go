package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/avatars"
	"github.com/filenext/nextfile/internal/bootstrap"
	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/database"
	"github.com/filenext/nextfile/internal/gateway"
	"github.com/filenext/nextfile/internal/handlers"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/filenext/nextfile/internal/vector"
	"github.com/filenext/nextfile/internal/web"
	"github.com/gin-gonic/gin"
)

var version = "dev"

func browserURL(host, port string) string {
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	return "http://" + host + ":" + port
}

func main() {
	bootstrap.Init()
	cfg := config.Load()
	db, err := database.Open(cfg)
	if err != nil {
		log.Fatal(err)
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), middleware.RequestID(), middleware.SecurityHeaders(), middleware.CORS(cfg), middleware.AccessControl(db))

	captcha := services.NewCaptchaStore()
	captchaLimiter := services.NewIPRateLimiter(30, time.Minute)
	limiter := services.NewSecurityLoginLimiter(db)
	mailer := &services.Mailer{}
	ldapAuth := &services.LDAPAuth{}
	oauthSvc := &services.OAuthService{DB: db}
	cloudOAuthSvc := &services.CloudOAuthService{DB: db}
	ooSvc := &services.OnlyOfficeService{DB: db, VersionsDir: cfg.StorageLocalRoot + "/versions"}

	storageMgr := &storage.Manager{DB: db, Cfg: cfg}
	provisionSvc := services.NewUserProvisionService(db, storageMgr)
	if err := provisionSvc.EnsureAllUsers(); err != nil {
		log.Printf("warn: provision user folders: %v", err)
	}
	oauthSvc.Provision = provisionSvc

	permSvc := services.NewPermissionService(db)
	patSvc := services.NewPATService(db, permSvc)
	gatewayFS := gateway.NewFS(db, storageMgr, permSvc, patSvc)
	gatewaySrv := gateway.NewServer(gatewayFS)
	gatewaySrv.Reload()

	authH := &handlers.AuthHandler{DB: db, Cfg: cfg, Limiter: limiter, Captcha: captcha, CaptchaLimiter: captchaLimiter, LDAP: ldapAuth, Mailer: mailer, Provision: provisionSvc}
	oauthH := &handlers.OAuthHandler{DB: db, Cfg: cfg, OAuth: oauthSvc, Limiter: limiter}
	settingsH := &handlers.AdminSettingsHandler{
		DB: db, Cfg: cfg, Manager: storageMgr, Mailer: mailer, LDAP: ldapAuth, Captcha: captcha, Gateway: gatewaySrv,
	}
	tokenH := &handlers.TokenHandler{DB: db, PAT: patSvc}
	userH := &handlers.UserHandler{DB: db, Provision: provisionSvc}
	cfgH := &handlers.SysConfigHandler{DB: db}
	logH := &handlers.SysLogHandler{DB: db}
	overviewH := &handlers.AdminOverviewHandler{DB: db, Cfg: cfg}
	siteH := &handlers.SiteHandler{DB: db}
	vectorIndexer := vector.NewDocumentIndexer(db, cfg)
	docSvc := &services.AgentDocumentService{DB: db, Manager: storageMgr, Indexer: vectorIndexer}
	aiDirSvc := &services.AIDirectoryService{DB: db, Perm: permSvc, Docs: docSvc}
	events := services.NewEventBus(db)
	events.SetDocumentService(docSvc)
	events.SetAIDirectoryService(aiDirSvc)
	fileH := &handlers.FileHandler{
		DB: db, Manager: storageMgr, Perm: permSvc, Events: events, Cfg: cfg,
		UploadSessions: &services.UploadSessionService{DB: db, Cfg: cfg},
	}
	services.StartUploadSessionCleaner(fileH.UploadSessions)
	ooH := &handlers.OnlyOfficeHandler{FileH: fileH, OO: ooSvc, Cfg: cfg}
	storageH := &handlers.StorageHandler{DB: db, Manager: storageMgr, Perm: permSvc}
	storageCloudH := &handlers.StorageCloudOAuthHandler{DB: db, Cfg: cfg, CloudOAuth: cloudOAuthSvc}
	syncEngine := services.NewStorageSyncEngine(db, storageMgr)
	services.StartStorageSyncScheduler(syncEngine)
	storageSyncH := &handlers.StorageSyncHandler{DB: db, Engine: syncEngine}
	permH := &handlers.PermissionHandler{DB: db, Perm: permSvc}
	shareH := &handlers.ShareHandler{DB: db, Manager: storageMgr, Perm: permSvc, Cfg: cfg}
	pluginH := &handlers.PluginHandler{DB: db}
	agentH := &handlers.AgentHandler{DB: db, Docs: docSvc, AIDir: aiDirSvc, Perm: permSvc}
	aiDirH := &handlers.AIDirectoryHandler{AIDir: aiDirSvc}
	deptH := &handlers.DepartmentHandler{DB: db}
	avatarSvc := &avatars.Service{Root: cfg.AvatarsRoot}
	if err := avatarSvc.EnsureDirs(); err != nil {
		log.Fatal(err)
	}
	avatarH := &handlers.AvatarHandler{DB: db, Avatar: avatarSvc}
	healthH := &handlers.HealthHandler{DB: db, Cfg: cfg, Indexer: vectorIndexer}

	r.GET("/api/health", healthH.Check)
	r.GET("/api/site/branding", siteH.GetBranding)
	r.GET("/api/auth/oauth/providers", oauthH.PublicProviders)
	r.GET("/api/public/files/onlyoffice-download", ooH.PublicDownload)

	auth := r.Group("/api/auth")
	{
		auth.GET("/config", authH.Config)
		auth.GET("/captcha", authH.GetCaptcha)
		auth.POST("/login", authH.Login)
		auth.POST("/totp", authH.VerifyTOTP)
		auth.POST("/register", authH.Register)
		auth.POST("/forgot-password", authH.ForgotPassword)
		auth.POST("/reset-password", authH.ResetPassword)
		auth.GET("/oauth/:providerId", oauthH.Start)
		auth.GET("/oauth/:providerId/callback", oauthH.Callback)
		auth.GET("/me", middleware.Auth(cfg, db), authH.Me)
		auth.GET("/timezones", middleware.Auth(cfg, db), authH.Timezones)
		auth.PUT("/profile", middleware.Auth(cfg, db), authH.Profile)
		auth.POST("/logout", middleware.Auth(cfg, db), authH.Logout)
		auth.POST("/change-password", middleware.Auth(cfg, db), authH.ChangePassword)
		auth.POST("/avatar", middleware.Auth(cfg, db), avatarH.UploadUserAvatar)
		auth.PUT("/avatar", middleware.Auth(cfg, db), avatarH.SetUserAvatarPreset)
		auth.DELETE("/avatar", middleware.Auth(cfg, db), avatarH.DeleteUserAvatar)
		auth.GET("/totp/status", middleware.Auth(cfg, db), settingsH.TOTPStatus)
		auth.POST("/totp/setup", middleware.Auth(cfg, db), settingsH.TOTPSetup)
		auth.POST("/totp/confirm", middleware.Auth(cfg, db), settingsH.TOTPConfirm)
		auth.POST("/totp/disable", middleware.Auth(cfg, db), settingsH.TOTPDisable)
	}

	meTokens := r.Group("/api/me/tokens", middleware.Auth(cfg, db))
	{
		meTokens.GET("", tokenH.List)
		meTokens.GET("/permission-ceiling", tokenH.PermissionCeiling)
		meTokens.POST("", tokenH.Create)
		meTokens.PATCH("/:id", tokenH.Patch)
		meTokens.DELETE("/:id", tokenH.Delete)
	}

	adminSettings := r.Group("/api/admin/settings", middleware.Auth(cfg, db), middleware.RequireAdmin())
	{
		adminSettings.GET("/:section", settingsH.Get)
		adminSettings.PUT("/:section", settingsH.Put)
		adminSettings.POST("/email/test", settingsH.TestEmail)
		adminSettings.POST("/ldap/test", settingsH.TestLDAP)
		adminSettings.POST("/security/captcha/preview", settingsH.CaptchaPreview)
		adminSettings.GET("/security/totp/status", settingsH.TOTPStatus)
		adminSettings.POST("/security/totp/setup", settingsH.TOTPSetup)
		adminSettings.POST("/security/totp/confirm", settingsH.TOTPConfirm)
		adminSettings.POST("/security/totp/disable", settingsH.TOTPDisable)
	}

	users := r.Group("/api/users", middleware.Auth(cfg, db), middleware.RequireAdmin())
	{
		users.GET("", userH.List)
		users.POST("", userH.Create)
		users.PUT("/:uid", userH.Update)
		users.POST("/:uid/disabled", userH.SetDisabled)
		users.DELETE("/:uid", middleware.RequireSuperAdmin(), userH.Delete)
		users.POST("/:uid/reset-password", userH.ResetPassword)
		users.POST("/:uid/avatar", avatarH.UploadUserAvatarAdmin)
		users.PUT("/:uid/avatar", avatarH.SetUserAvatarPresetAdmin)
		users.DELETE("/:uid/avatar", avatarH.DeleteUserAvatarAdmin)
		users.GET("/:uid/tokens", tokenH.AdminListForUser)
		users.POST("/:uid/tokens", tokenH.AdminCreateForUser)
		users.DELETE("/:uid/tokens/:id", tokenH.AdminDeleteForUser)
	}

	sysCfg := r.Group("/api/sys-configs")
	{
		sysCfg.GET("", middleware.Auth(cfg, db), cfgH.List)
		sysCfg.GET("/value", middleware.Auth(cfg, db), cfgH.GetPublicValue)
		sysCfg.POST("", middleware.Auth(cfg, db), middleware.RequireAdmin(), cfgH.Create)
		sysCfg.PUT("/:cid", middleware.Auth(cfg, db), middleware.RequireAdmin(), cfgH.Update)
		sysCfg.DELETE("/:cid", middleware.Auth(cfg, db), middleware.RequireSuperAdmin(), cfgH.Delete)
	}

	sysLogs := r.Group("/api/sys-logs", middleware.Auth(cfg, db), middleware.RequireAdmin())
	{
		sysLogs.GET("", logH.List)
	}

	adminOverview := r.Group("/api/admin/overview", middleware.Auth(cfg, db), middleware.RequireAdmin())
	{
		adminOverview.GET("", overviewH.Get)
	}

	site := r.Group("/api/site", middleware.Auth(cfg, db), middleware.RequireAdmin())
	{
		site.PUT("/branding", siteH.UpdateBranding)
	}

	storages := r.Group("/api/storages", middleware.Auth(cfg, db))
	{
		storages.GET("", storageH.List)
		storages.GET("/:id/cloud-info", storageH.CloudInfo)
		storages.POST("/test", middleware.RequireAdmin(), storageH.TestConfig)
		storages.POST("", middleware.RequireAdmin(), storageH.Create)
		storages.PUT("/:id", middleware.RequireAdmin(), storageH.Update)
		storages.DELETE("/:id", middleware.RequireSuperAdmin(), storageH.Delete)
		storages.POST("/:id/test", middleware.RequireAdmin(), storageH.Test)
		storages.GET("/cloud-oauth/callback-url", middleware.RequireAdmin(), storageCloudH.CallbackURLPreview)
		storages.GET("/:id/cloud-oauth/url", middleware.RequireAdmin(), storageCloudH.AuthURL)
		storages.GET("/:id/cloud-oauth/start", middleware.RequireAdmin(), storageCloudH.Start)
	}
	r.GET("/api/storages/cloud-oauth/:platform/callback", storageCloudH.Callback)

	storageSyncs := r.Group("/api/admin/storage-syncs", middleware.Auth(cfg, db), middleware.RequireAdmin())
	{
		storageSyncs.GET("", storageSyncH.List)
		storageSyncs.POST("", storageSyncH.Create)
		storageSyncs.PUT("/:id", storageSyncH.Update)
		storageSyncs.DELETE("/:id", middleware.RequireSuperAdmin(), storageSyncH.Delete)
		storageSyncs.POST("/:id/run", storageSyncH.Run)
	}

	files := r.Group("/api/files", middleware.Auth(cfg, db))
	{
		files.GET("", fileH.List)
		files.GET("/info", fileH.Info)
		files.POST("/upload", fileH.Upload)
		files.POST("/upload/init", fileH.UploadInit)
		files.GET("/upload/:id", fileH.UploadStatus)
		files.PUT("/upload/:id/chunks/:index", fileH.UploadChunk)
		files.POST("/upload/:id/complete", fileH.UploadComplete)
		files.DELETE("/upload/:id", fileH.UploadAbort)
		files.GET("/download", fileH.Download)
		files.DELETE("", fileH.Delete)
		files.POST("/mkdir", fileH.Mkdir)
		files.POST("/rename", fileH.Rename)
		files.POST("/copy", fileH.Copy)
		files.POST("/move", fileH.Move)
		files.GET("/preview", fileH.Preview)
		files.POST("/direct-link", fileH.DirectLink)
		files.POST("/cloud-share", fileH.CloudShare)
		files.POST("/pack", fileH.PackDownload)
		files.GET("/onlyoffice/config", ooH.EditorConfig)
		files.GET("/onlyoffice/revisions", ooH.Revisions)
		files.GET("/onlyoffice/revisions/download", ooH.DownloadRevision)
		files.POST("/onlyoffice/revisions/restore", ooH.RestoreRevision)
		files.GET("/onlyoffice/status", ooH.Status)
		files.GET("/onlyoffice/presence", ooH.Presence)
		files.POST("/onlyoffice/presence", ooH.Presence)
	}
	r.POST("/api/files/onlyoffice/callback", ooH.Callback)

	r.GET("/api/public/files/download", fileH.PublicDownload)
	r.GET("/api/public/shares/:token", shareH.PublicGet)
	r.GET("/api/public/shares/:token/download", shareH.PublicDownload)
	r.GET("/api/public/shares/:token/pack", shareH.PublicPack)
	r.GET("/api/public/pickup/:code", shareH.PublicPickupGet)
	r.GET("/api/public/pickup/:code/download", shareH.PublicPickupDownload)

	shares := r.Group("/api/shares", middleware.Auth(cfg, db))
	{
		shares.POST("", shareH.Create)
		shares.GET("/pickup/active", shareH.GetActivePickup)
		shares.POST("/pickup", shareH.CreatePickup)
	}

	perms := r.Group("/api/permissions", middleware.Auth(cfg, db))
	{
		perms.GET("/effective", permH.Effective)
		perms.GET("/presets", permH.Presets)
		perms.GET("/mounts", middleware.RequireAdmin(), permH.ListMounts)
		perms.PUT("/mounts", middleware.RequireAdmin(), permH.PutMount)
		perms.DELETE("/mounts/:id", middleware.RequireSuperAdmin(), permH.DeleteMount)
		perms.GET("/acl", middleware.RequireAdmin(), permH.ListACL)
		perms.PUT("/acl", middleware.RequireAdmin(), permH.PutACL)
		perms.DELETE("/acl/:id", middleware.RequireSuperAdmin(), permH.DeleteACL)
	}

	plugins := r.Group("/api/plugins", middleware.Auth(cfg, db))
	{
		plugins.GET("", pluginH.List)
		plugins.POST("", middleware.RequireAdmin(), pluginH.Create)
		plugins.PUT("/:id", middleware.RequireAdmin(), pluginH.Update)
		plugins.DELETE("/:id", middleware.RequireSuperAdmin(), pluginH.Delete)
		plugins.GET("/:id/health", pluginH.Health)
	}

	agents := r.Group("/api/agents", middleware.Auth(cfg, db))
	{
		agents.GET("", agentH.List)
		agents.GET("/:id", agentH.Get)
		agents.POST("", middleware.RequireAdmin(), agentH.Create)
		agents.PUT("/:id", middleware.RequireAdmin(), agentH.Update)
		agents.DELETE("/:id", middleware.RequireSuperAdmin(), agentH.Delete)
		agents.POST("/:id/test", middleware.RequireAdmin(), agentH.Test)
		agents.POST("/:id/chat", agentH.Chat)
		agents.POST("/:id/files", agentH.UploadFile)
		agents.POST("/:id/avatar", middleware.RequireAdmin(), avatarH.UploadAgentAvatar)
		agents.PUT("/:id/avatar", middleware.RequireAdmin(), avatarH.SetAgentAvatarPreset)
		agents.DELETE("/:id/avatar", middleware.RequireAdmin(), avatarH.DeleteAgentAvatar)
	}

	aiDirs := r.Group("/api/ai/directories", middleware.Auth(cfg, db))
	{
		aiDirs.GET("/status", aiDirH.Status)
		aiDirs.GET("/documents", aiDirH.Documents)
		aiDirs.GET("", middleware.RequireAdmin(), aiDirH.List)
		aiDirs.PUT("", middleware.RequireAdmin(), aiDirH.Put)
		aiDirs.POST("/reindex", middleware.RequireAdmin(), aiDirH.Reindex)
		aiDirs.DELETE("/:id", middleware.RequireSuperAdmin(), aiDirH.Delete)
	}

	r.GET("/api/avatars/presets", middleware.Auth(cfg, db), avatarH.ListPresets)

	departments := r.Group("/api/departments", middleware.Auth(cfg, db))
	{
		departments.GET("", deptH.List)
		departments.POST("", middleware.RequireAdmin(), deptH.Create)
		departments.PUT("/:id", middleware.RequireAdmin(), deptH.Update)
		departments.DELETE("/:id", middleware.RequireSuperAdmin(), deptH.Delete)
	}

	rootFS := web.RootFS()
	r.Static("/avatars", cfg.AvatarsRoot)
	r.StaticFS("/assets", web.Assets())
	serveIndex := func(c *gin.Context) {
		http.ServeFileFS(c.Writer, c.Request, rootFS, "index.html")
	}
	r.GET("/", serveIndex)
	r.NoRoute(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.Status(http.StatusNotFound)
			return
		}
		serveIndex(c)
	})

	addr := cfg.Host + ":" + cfg.Port
	log.Printf("NextFile %s listening on %s", version, addr)
	if web.Embedded() || os.Getenv("NEXTFILE_OPEN_BROWSER") == "1" {
		url := browserURL(cfg.Host, cfg.Port)
		go func() {
			time.Sleep(400 * time.Millisecond)
			bootstrap.OpenBrowser(url)
		}()
	}
	if err := r.Run(addr); err != nil {
		log.Fatal(err)
	}
}
