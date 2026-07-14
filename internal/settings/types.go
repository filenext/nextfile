package settings

import "strings"

type General struct {
	PageSize       int    `json:"page_size"`
	LocalFilesRoot string `json:"local_files_root"`
}

type OAuthProvider struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Type         string `json:"type"` // github, microsoft, google, baidu, custom
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	AuthURL      string `json:"auth_url,omitempty"`
	TokenURL     string `json:"token_url,omitempty"`
	UserInfoURL  string `json:"user_info_url,omitempty"`
	Scopes       string `json:"scopes,omitempty"`
	IconURL      string `json:"icon_url,omitempty"`
	Enabled      bool   `json:"enabled"`
}

type OAuth struct {
	Enabled   bool            `json:"enabled"`
	Providers []OAuthProvider `json:"providers"`
}

// CloudStorageApp 云盘应用凭证（用于存储源授权与同步，与登录 OAuth 分离）。
type CloudStorageApp struct {
	Platform     string `json:"platform"` // microsoft, google, baidu
	Name         string `json:"name"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	AuthURL      string `json:"auth_url,omitempty"`
	TokenURL     string `json:"token_url,omitempty"`
	Scopes       string `json:"scopes,omitempty"`
	Enabled      bool   `json:"enabled"`
}

type CloudStorage struct {
	Enabled bool              `json:"enabled"`
	Apps    []CloudStorageApp `json:"apps"`
}

// CaptchaConfig 控制登录验证码的生成规则与安全策略。
type CaptchaConfig struct {
	Type           string `json:"type"`            // digit | string | math
	Length         int    `json:"length"`          // 字符数量（digit/string 生效）
	NoiseLevel     string `json:"noise_level"`     // low | medium | high
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	ExpirySeconds  int    `json:"expiry_seconds"`  // 有效期（秒），过期即失效
	CaseSensitive  bool   `json:"case_sensitive"`  // 校验是否区分大小写（string 生效）
	ObfuscateImage bool   `json:"obfuscate_image"` // 下发前对图片字节做混淆，前端还原后再渲染
}

type Security struct {
	CaptchaEnabled       bool `json:"captcha_enabled"`
	Captcha              CaptchaConfig `json:"captcha"`
	LoginFailWindowSec   int  `json:"login_fail_window_sec"`
	LoginFailMax         int  `json:"login_fail_max"`
	LoginBanSec          int  `json:"login_ban_sec"`
	PasswordMinLen       int  `json:"password_min_len"`
	PasswordRequireUpper bool `json:"password_require_upper"`
	PasswordRequireLower bool `json:"password_require_lower"`
	PasswordRequireDigit bool `json:"password_require_digit"`
	PasswordRequireSpecial bool `json:"password_require_special"`
	Admin2FAEnabled      bool `json:"admin_2fa_enabled"`
}

type Access struct {
	IPBlacklist []string `json:"ip_blacklist"`
	UABlacklist []string `json:"ua_blacklist"`
}

type EmailTemplates struct {
	ResetPassword string `json:"reset_password"`
	Register      string `json:"register"`
	Test          string `json:"test"`
}

type Email struct {
	Enabled   bool           `json:"enabled"`
	SMTPHost  string         `json:"smtp_host"`
	SMTPPort  int            `json:"smtp_port"`
	SMTPUser  string         `json:"smtp_user"`
	SMTPPass  string         `json:"smtp_pass"`
	From      string         `json:"from"`
	UseTLS    bool           `json:"use_tls"`
	Templates EmailTemplates `json:"templates"`
}

type LDAP struct {
	Enabled    bool   `json:"enabled"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	UseTLS     bool   `json:"use_tls"`
	BindDN     string `json:"bind_dn"`
	BindPass   string `json:"bind_pass"`
	BaseDN     string `json:"base_dn"`
	UserFilter string `json:"user_filter"`
	UsernameAttr string `json:"username_attr"`
	EmailAttr    string `json:"email_attr"`
}

type OnlyOffice struct {
	Enabled         bool   `json:"enabled"`
	ServerURL       string `json:"server_url"`
	JWTSecret       string `json:"jwt_secret"`
	VersionKeep     int    `json:"version_keep"`
	CallbackBaseURL string `json:"callback_base_url"` // Document Server 访问本系统的根地址
}

type PublicOAuthProvider struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	IconURL string `json:"icon_url,omitempty"`
}

func DefaultGeneral() General {
	return General{PageSize: 20, LocalFilesRoot: ""}
}

func DefaultOAuth() OAuth {
	return OAuth{Enabled: false, Providers: []OAuthProvider{}}
}

func DefaultCloudStorage() CloudStorage {
	return CloudStorage{
		Enabled: false,
		Apps: []CloudStorageApp{
			{
				Platform:     "microsoft",
				Name:         "Microsoft OneDrive",
				AuthURL:      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
				TokenURL:     "https://login.microsoftonline.com/common/oauth2/v2.0/token",
				Scopes:       "offline_access Files.ReadWrite.All User.Read",
				Enabled:      false,
			},
			{
				Platform:     "google",
				Name:         "Google Drive",
				AuthURL:      "https://accounts.google.com/o/oauth2/v2/auth",
				TokenURL:     "https://oauth2.googleapis.com/token",
				Scopes:       "https://www.googleapis.com/auth/drive offline_access",
				Enabled:      false,
			},
			{
				Platform:     "baidu",
				Name:         "百度网盘",
				AuthURL:      "https://openapi.baidu.com/oauth/2.0/authorize",
				TokenURL:     "https://openapi.baidu.com/oauth/2.0/token",
				Scopes:       "basic,netdisk",
				Enabled:      false,
			},
		},
	}
}

func MergeCloudStorageDefaults(cfg CloudStorage) CloudStorage {
	defaults := DefaultCloudStorage()
	existing := map[string]bool{}
	for _, a := range cfg.Apps {
		existing[a.Platform] = true
	}
	for _, a := range defaults.Apps {
		if !existing[a.Platform] {
			cfg.Apps = append(cfg.Apps, a)
		}
	}
	for i := range cfg.Apps {
		if cfg.Apps[i].Platform == "baidu" {
			cfg.Apps[i].Scopes = SanitizeBaiduCloudScopes(cfg.Apps[i].Scopes)
		}
	}
	return cfg
}

// SanitizeBaiduCloudScopes 去掉百度个人开发者通常无法申请的 share 等 scope。
func SanitizeBaiduCloudScopes(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "basic,netdisk"
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "share" {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return "basic,netdisk"
	}
	return strings.Join(out, ",")
}

// MergeOAuthDefaults 为已有配置补充缺失的登录 OAuth 预设（仅 GitHub，不含云盘）。
func MergeOAuthDefaults(cfg OAuth) OAuth {
	preset := OAuthProvider{
		ID:      "github",
		Name:    "GitHub",
		Type:    "github",
		Scopes:  "read:user user:email",
		Enabled: false,
	}
	for _, p := range cfg.Providers {
		if p.ID == preset.ID {
			return cfg
		}
	}
	cfg.Providers = append(cfg.Providers, preset)
	return cfg
}

func DefaultSecurity() Security {
	return Security{
		CaptchaEnabled:       false,
		Captcha:              DefaultCaptcha(),
		LoginFailWindowSec:   60,
		LoginFailMax:         5,
		LoginBanSec:          600,
		PasswordMinLen:       8,
		PasswordRequireUpper: false,
		PasswordRequireLower: true,
		PasswordRequireDigit: true,
		PasswordRequireSpecial: false,
		Admin2FAEnabled:      false,
	}
}

func DefaultCaptcha() CaptchaConfig {
	return CaptchaConfig{
		Type:           "digit",
		Length:         4,
		NoiseLevel:     "low",
		Width:          120,
		Height:         44,
		ExpirySeconds:  180,
		CaseSensitive:  false,
		ObfuscateImage: true,
	}
}

// NormalizeCaptcha 校验并回填验证码配置，保证生成参数处于合理范围。
func NormalizeCaptcha(c CaptchaConfig) CaptchaConfig {
	d := DefaultCaptcha()
	switch c.Type {
	case "digit", "string", "math":
	default:
		c.Type = d.Type
	}
	switch c.NoiseLevel {
	case "low", "medium", "high":
	default:
		c.NoiseLevel = d.NoiseLevel
	}
	c.Length = clampInt(c.Length, 2, 8, d.Length)
	c.Width = clampInt(c.Width, 80, 400, d.Width)
	c.Height = clampInt(c.Height, 30, 200, d.Height)
	c.ExpirySeconds = clampInt(c.ExpirySeconds, 30, 1800, d.ExpirySeconds)
	if c.Type != "string" {
		c.CaseSensitive = false
	}
	return c
}

// MergeSecurityDefaults 为历史数据补齐验证码配置的默认值。
func MergeSecurityDefaults(cfg Security) Security {
	cfg.Captcha = NormalizeCaptcha(cfg.Captcha)
	return cfg
}

func clampInt(v, min, max, fallback int) int {
	if v <= 0 {
		return fallback
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func DefaultAccess() Access {
	return Access{IPBlacklist: []string{}, UABlacklist: []string{}}
}

func DefaultEmail() Email {
	return Email{
		Enabled:  false,
		SMTPPort: 587,
		UseTLS:   true,
		Templates: EmailTemplates{
			ResetPassword: "您好 {{username}}，请点击链接重置密码：{{link}}",
			Register:      "欢迎注册 {{site_name}}，您的账号 {{username}} 已创建。",
			Test:          "这是一封来自 {{site_name}} 的测试邮件。",
		},
	}
}

func DefaultLDAP() LDAP {
	return LDAP{
		Port:         389,
		UserFilter:   "(uid=%s)",
		UsernameAttr: "uid",
		EmailAttr:    "mail",
	}
}

func DefaultOnlyOffice() OnlyOffice {
	return OnlyOffice{Enabled: false, VersionKeep: 5}
}
