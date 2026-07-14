package handlers

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/middleware"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/security"
	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type OAuthHandler struct {
	DB      *gorm.DB
	Cfg     *config.Config
	OAuth   *services.OAuthService
	Limiter *services.SecurityLoginLimiter
}

func (h *OAuthHandler) Start(c *gin.Context) {
	cfg := settings.LoadOAuth(h.DB)
	if !cfg.Enabled {
		response.BizFail(c, "OAuth 未启用", 400)
		return
	}
	providerID := c.Param("providerId")
	provider, err := h.OAuth.FindProvider(cfg, providerID)
	if err != nil {
		response.BizFail(c, err.Error(), 404)
		return
	}
	baseURL := publicBaseURL(c)
	redirectURI := services.OAuthRedirectURI(baseURL, providerID)
	url, err := h.OAuth.BuildAuthURL(cfg, provider, redirectURI, h.Cfg.SecretKey)
	if err != nil {
		response.BizFail(c, err.Error(), 500)
		return
	}
	c.Redirect(http.StatusFound, url)
}

func (h *OAuthHandler) Callback(c *gin.Context) {
	cfg := settings.LoadOAuth(h.DB)
	providerID := c.Param("providerId")
	st, err := h.OAuth.ParseState(c.Query("state"), h.Cfg.SecretKey)
	if err != nil || st.ProviderID != providerID {
		c.Redirect(http.StatusFound, "/login?error=oauth_state")
		return
	}
	provider, err := h.OAuth.FindProvider(cfg, providerID)
	if err != nil {
		c.Redirect(http.StatusFound, "/login?error=oauth_provider")
		return
	}
	code := c.Query("code")
	if code == "" {
		c.Redirect(http.StatusFound, "/login?error=oauth_denied")
		return
	}
	baseURL := publicBaseURL(c)
	redirectURI := services.OAuthRedirectURI(baseURL, providerID)
	token, err := h.OAuth.Exchange(cfg, provider, redirectURI, code)
	if err != nil {
		c.Redirect(http.StatusFound, "/login?error=oauth_exchange")
		return
	}
	profile, err := h.OAuth.FetchProfile(provider, token)
	if err != nil {
		c.Redirect(http.StatusFound, "/login?error=oauth_profile")
		return
	}
	user, err := h.OAuth.FindOrCreateUser(providerID, profile)
	if err != nil {
		c.Redirect(http.StatusFound, "/login?error=oauth_user")
		return
	}
	if user.Disabled != 0 {
		c.Redirect(http.StatusFound, "/login?error=disabled")
		return
	}
	if !user.CanWebLogin() {
		c.Redirect(http.StatusFound, "/login?error=web_login_disabled")
		return
	}
	ip := middleware.ClientIP(c)
	h.Limiter.Clear(ip)
	jwtToken, _, err := security.CreateToken(h.Cfg.SecretKey, h.Cfg.JWTAlgorithm, h.Cfg.JWTExpireDays, user.ID, user.Username, user.Role)
	if err != nil {
		c.Redirect(http.StatusFound, "/login?error=token")
		return
	}
	services.LogAction(h.DB, c, "login", "success", "login.oauth", user, providerID)
	c.Redirect(http.StatusFound, fmt.Sprintf("/login?oauth_token=%s", jwtToken))
}

func publicBaseURL(c *gin.Context) string {
	scheme := "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := c.Request.Host
	if fwd := c.GetHeader("X-Forwarded-Host"); fwd != "" {
		host = strings.Split(fwd, ",")[0]
	}
	return scheme + "://" + strings.TrimSpace(host)
}

func (h *OAuthHandler) PublicProviders(c *gin.Context) {
	cfg := settings.LoadOAuth(h.DB)
	if !cfg.Enabled {
		response.OK(c, gin.H{"enabled": false, "providers": []settings.PublicOAuthProvider{}}, "")
		return
	}
	var items []settings.PublicOAuthProvider
	for _, p := range cfg.Providers {
		if !p.Enabled {
			continue
		}
		items = append(items, settings.PublicOAuthProvider{
			ID: p.ID, Name: p.Name, Type: p.Type, IconURL: p.IconURL,
		})
	}
	response.OK(c, gin.H{"enabled": true, "providers": items}, "")
}
