package models

import "time"

type User struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	Username        string    `gorm:"size:64;uniqueIndex;not null" json:"username"`
	Email           *string   `gorm:"size:128;uniqueIndex" json:"-"`
	PasswordHash    string    `gorm:"size:255;not null" json:"-"`
	NTLMHash        string    `gorm:"size:64" json:"-"` // MD4(UTF16LE pwd) hex，供 SMB NTLM 鉴权
	Role            string    `gorm:"size:32;not null;default:user" json:"role"`
	Disabled        int       `gorm:"not null;default:0" json:"disabled"`
	WebLoginEnabled int       `gorm:"not null;default:1" json:"web_login_enabled"` // 0 = 禁止 Web 登录（如 guest）
	RealName        *string   `gorm:"size:64" json:"real_name"`
	DepartmentID    *uint     `gorm:"index" json:"department_id"`
	Timezone        string    `gorm:"size:64;not null;default:UTC" json:"timezone"`
	AvatarURL       *string   `gorm:"size:512" json:"avatar_url"`
	TOTPSecret      *string   `gorm:"size:64" json:"-"`
	TOTPEnabled     int       `gorm:"not null;default:0" json:"-"`
	CreatedAt       time.Time `json:"created_at"`
}

type OAuthAccount struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	UserID     uint      `gorm:"index;not null;uniqueIndex:idx_oauth_provider_subject" json:"user_id"`
	ProviderID string    `gorm:"size:64;not null;uniqueIndex:idx_oauth_provider_subject" json:"provider_id"`
	Subject    string    `gorm:"size:128;not null;uniqueIndex:idx_oauth_provider_subject" json:"subject"`
	CreatedAt  time.Time `json:"created_at"`
}

func (OAuthAccount) TableName() string { return "oauth_accounts" }

type FileRevision struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	StorageID  uint      `gorm:"index;not null" json:"storage_id"`
	Path       string    `gorm:"size:512;not null;index" json:"path"`
	Version    int       `gorm:"not null" json:"version"`
	BackupPath string    `gorm:"size:512;not null" json:"backup_path"`
	Size       int64     `gorm:"not null;default:0" json:"size"`
	CreatedBy  uint      `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
}

func (FileRevision) TableName() string { return "file_revisions" }

func (User) TableName() string { return "users" }

const (
	RoleUser       = "user"
	RoleAdmin      = "admin"
	RoleSuperAdmin = "superadmin"
)

// SystemUsernames 系统内置账号：不可删除、不可改角色。
var SystemUsernames = map[string]struct{}{
	"admin":      {},
	"guest":      {},
	"superadmin": {},
}

func IsSystemUsername(username string) bool {
	_, ok := SystemUsernames[username]
	return ok
}

func (u User) IsSuperAdmin() bool { return u.Role == RoleSuperAdmin }

// IsAdmin 含超级管理员（可进入管理后台、绕过路径 ACL 等）。
func (u User) IsAdmin() bool { return u.Role == RoleAdmin || u.Role == RoleSuperAdmin }

func (u User) IsSystemUser() bool {
	return IsSystemUsername(u.Username) || u.Role == RoleSuperAdmin
}

func (u User) CanWebLogin() bool { return u.WebLoginEnabled != 0 }

// TokenScope 个人访问令牌的路径范围。
type TokenScope struct {
	StorageID uint   `json:"storage_id"`
	Path      string `json:"path"`
}

// PersonalAccessToken 个人访问令牌（仅存 hash，明文只在创建时返回一次）。
type PersonalAccessToken struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	UserID      uint       `gorm:"index;not null" json:"user_id"`
	Name        string     `gorm:"size:128;not null" json:"name"`
	TokenPrefix string     `gorm:"size:16;not null;index" json:"token_prefix"`
	TokenHash   string     `gorm:"size:64;not null;uniqueIndex" json:"-"`
	PermMask    int        `gorm:"not null;default:0" json:"perm_mask"`
	ScopesJSON  string     `gorm:"type:text" json:"-"` // JSON []TokenScope
	Enabled     int        `gorm:"not null;default:1" json:"enabled"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	CreatedBy   *uint      `json:"created_by"` // 管理员代发时记录
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

func (PersonalAccessToken) TableName() string { return "personal_access_tokens" }

type PasswordResetToken struct {
	ID        uint       `gorm:"primaryKey"`
	UserID    uint       `gorm:"index;not null"`
	Token     string     `gorm:"size:64;uniqueIndex;not null"`
	ExpiresAt time.Time  `gorm:"not null"`
	UsedAt    *time.Time
	CreatedAt time.Time
}

func (PasswordResetToken) TableName() string { return "password_reset_tokens" }

type AuthRevokedToken struct {
	ID         uint       `gorm:"primaryKey"`
	JTI        string     `gorm:"size:64;uniqueIndex;not null"`
	RevokedAt  time.Time  `gorm:"not null"`
	ExpiresAt  *time.Time
}

type SysConfig struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Category  string    `gorm:"size:64;not null;uniqueIndex:idx_cat_code" json:"category"`
	Code      string    `gorm:"size:128;not null;uniqueIndex:idx_cat_code" json:"code"`
	Value     string    `gorm:"type:text" json:"value"`
	Status    string    `gorm:"size:32;default:active" json:"status"`
	Version   string    `gorm:"size:32" json:"version"`
	UpdatedBy *uint     `json:"updated_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SysLog struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	IP        string    `gorm:"size:45" json:"ip"`
	UserID    *uint     `json:"user_id"`
	Username  string    `gorm:"size:64" json:"username"`
	Tag       string    `gorm:"size:32" json:"tag"`
	Result    string    `gorm:"size:16" json:"result"`
	Action    string    `gorm:"size:128" json:"action"`
	RequestID string    `gorm:"size:64" json:"request_id"`
	Remark    string    `gorm:"type:text" json:"remark"`
}

type Storage struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Name      string    `gorm:"size:128;not null" json:"name"`
	Driver    string    `gorm:"size:32;not null;default:local" json:"driver"`
	RootPath  string    `gorm:"size:512;not null;default:/" json:"root_path"`
	Config    string    `gorm:"type:text" json:"-"`
	Enabled   int       `gorm:"not null;default:1" json:"enabled"`
	SortOrder int       `gorm:"not null;default:0" json:"sort_order"`
	Remark    string    `gorm:"size:512" json:"remark"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (Storage) TableName() string { return "storages" }

func (s Storage) IsEnabled() bool { return s.Enabled != 0 }

type Agent struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	Slug         string    `gorm:"size:64;uniqueIndex;not null" json:"slug"`
	Name         string    `gorm:"size:128;not null" json:"name"`
	Description  string    `gorm:"size:512" json:"description"`
	Provider     string    `gorm:"size:32;not null;default:openai_compatible" json:"provider"`
	BaseURL      string    `gorm:"size:512;not null" json:"base_url"`
	APIKey       string    `gorm:"size:512" json:"-"`
	Model        string    `gorm:"size:128" json:"model"`
	SystemPrompt string    `gorm:"type:text" json:"system_prompt"`
	Config       string    `gorm:"type:text" json:"-"`
	Enabled      int       `gorm:"not null;default:1" json:"enabled"`
	AccessMode   string    `gorm:"size:16;not null;default:all" json:"access_mode"`
	SortOrder    int       `gorm:"not null;default:0" json:"sort_order"`
	AvatarURL    *string   `gorm:"size:512" json:"avatar_url"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (Agent) TableName() string { return "agents" }

func (a Agent) IsEnabled() bool { return a.Enabled != 0 }

type AgentDocument struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	UserID      uint      `gorm:"index;not null" json:"user_id"`
	AgentID     *uint     `gorm:"index" json:"agent_id"`
	StorageID   *uint     `gorm:"index" json:"storage_id"`
	Path        string    `gorm:"size:512" json:"path"`
	Filename    string    `gorm:"size:256;not null" json:"filename"`
	MimeType    string    `gorm:"size:128" json:"mime_type"`
	Size        int64     `gorm:"not null;default:0" json:"size"`
	Content     string    `gorm:"type:text" json:"-"`
	ContentHash string    `gorm:"size:64;index" json:"content_hash"`
	CharCount   int       `gorm:"not null;default:0" json:"char_count"`
	VectorStatus string    `gorm:"size:16;not null;default:pending" json:"vector_status"`
	ChunkCount   int       `gorm:"not null;default:0" json:"chunk_count"`
	Status       string    `gorm:"size:16;not null;default:ready" json:"status"`
	ErrorMsg    string    `gorm:"size:512" json:"error_msg"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (AgentDocument) TableName() string { return "agent_documents" }

type DocumentChunk struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	DocumentID uint      `gorm:"index;not null" json:"document_id"`
	StorageID  uint      `gorm:"index;not null" json:"storage_id"`
	Path       string    `gorm:"size:512;index" json:"path"`
	ChunkIndex int       `gorm:"not null;default:0" json:"chunk_index"`
	Content    string    `gorm:"type:text" json:"-"`
	CharStart  int       `gorm:"not null;default:0" json:"char_start"`
	CharEnd    int       `gorm:"not null;default:0" json:"char_end"`
	MilvusID   *int64    `gorm:"index" json:"milvus_id"`
	CreatedAt  time.Time `json:"created_at"`
}

func (DocumentChunk) TableName() string { return "document_chunks" }

type AIDirectoryConfig struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	StorageID uint      `gorm:"index;not null;uniqueIndex:idx_ai_dir_storage_path" json:"storage_id"`
	Path      string    `gorm:"size:512;not null;uniqueIndex:idx_ai_dir_storage_path" json:"path"`
	AgentID   uint      `gorm:"index;not null" json:"agent_id"`
	Enabled   int       `gorm:"not null;default:1" json:"enabled"`
	Inherit   int       `gorm:"not null;default:1" json:"inherit"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (AIDirectoryConfig) TableName() string { return "ai_directory_configs" }

func (c AIDirectoryConfig) IsEnabled() bool { return c.Enabled != 0 }

type Department struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Name      string    `gorm:"size:128;not null" json:"name"`
	ParentID  *uint     `gorm:"index" json:"parent_id"`
	SortOrder int       `gorm:"not null;default:0" json:"sort_order"`
	Remark    string    `gorm:"size:512" json:"remark"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (Department) TableName() string { return "departments" }

type AgentAccess struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	AgentID       uint      `gorm:"index;not null;uniqueIndex:idx_agent_principal" json:"agent_id"`
	PrincipalType string    `gorm:"size:16;not null;uniqueIndex:idx_agent_principal" json:"principal_type"`
	PrincipalID   uint      `gorm:"not null;uniqueIndex:idx_agent_principal" json:"principal_id"`
	CreatedAt     time.Time `json:"created_at"`
}

func (AgentAccess) TableName() string { return "agent_accesses" }

type StorageMount struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	StorageID     uint      `gorm:"index;not null" json:"storage_id"`
	PrincipalType string    `gorm:"size:16;not null;index" json:"principal_type"`
	PrincipalID   uint      `gorm:"not null;index" json:"principal_id"`
	RootPath      string    `gorm:"size:512;not null;default:/" json:"root_path"`
	PermMask      int       `gorm:"not null;default:891" json:"perm_mask"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (StorageMount) TableName() string { return "storage_mounts" }

type PathACLEntry struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	StorageID     uint      `gorm:"index;not null" json:"storage_id"`
	Path          string    `gorm:"size:512;not null" json:"path"`
	IsDir         int       `gorm:"not null;default:1" json:"is_dir"`
	PrincipalType string    `gorm:"size:16;not null" json:"principal_type"`
	PrincipalID   uint      `gorm:"not null" json:"principal_id"`
	PermAllow     int       `gorm:"not null;default:0" json:"perm_allow"`
	PermDeny      int       `gorm:"not null;default:0" json:"perm_deny"`
	Inherit       int       `gorm:"not null;default:1" json:"inherit"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (PathACLEntry) TableName() string { return "path_acl_entries" }

type ShareLink struct {
	ID            uint       `gorm:"primaryKey" json:"id"`
	Token         string     `gorm:"size:64;uniqueIndex;not null" json:"token"`
	StorageID     uint       `gorm:"not null" json:"storage_id"`
	Path          string     `gorm:"size:512;not null" json:"path"`
	PasswordHash  string     `gorm:"size:255" json:"-"`
	ExpiresAt     *time.Time `json:"expires_at"`
	MaxDownloads  int        `gorm:"not null;default:0" json:"max_downloads"`
	DownloadCount int        `gorm:"not null;default:0" json:"download_count"`
	CreatedBy     uint       `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
}

func (ShareLink) TableName() string { return "share_links" }

// PickupCode 短时取件码（无需登录，默认 5 分钟有效）。
type PickupCode struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	Code          string    `gorm:"size:8;uniqueIndex;not null" json:"code"`
	ShareToken    string    `gorm:"size:64;index" json:"share_token"`
	StorageID     uint      `gorm:"not null" json:"storage_id"`
	Path          string    `gorm:"size:512;not null" json:"path"`
	ExpiresAt     time.Time `gorm:"not null" json:"expires_at"`
	DownloadCount int       `gorm:"not null;default:0" json:"download_count"`
	CreatedBy     uint      `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

func (PickupCode) TableName() string { return "pickup_codes" }

type Plugin struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	PluginID   string    `gorm:"size:64;uniqueIndex;not null" json:"plugin_id"`
	Name       string    `gorm:"size:128;not null" json:"name"`
	Type       string    `gorm:"size:32;not null;default:ai" json:"type"`
	BaseURL    string    `gorm:"size:512" json:"base_url"`
	WebhookURL string    `gorm:"size:512" json:"webhook_url"`
	Hooks      string    `gorm:"type:text" json:"-"`
	Enabled    int       `gorm:"not null;default:1" json:"enabled"`
	Config     string    `gorm:"type:text" json:"-"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (Plugin) TableName() string { return "plugins" }

func (p Plugin) IsEnabled() bool { return p.Enabled != 0 }

type StorageSync struct {
	ID                      uint       `gorm:"primaryKey" json:"id"`
	Name                    string     `gorm:"size:128;not null" json:"name"`
	Enabled                 int        `gorm:"not null;default:1" json:"enabled"`
	SourceStorageID         uint       `gorm:"not null;index" json:"source_storage_id"`
	DestStorageID           uint       `gorm:"not null;index" json:"dest_storage_id"`
	SourcePath              string     `gorm:"size:512;not null;default:/" json:"source_path"`
	DestPath                string     `gorm:"size:512;not null;default:/" json:"dest_path"`
	Mode                    string     `gorm:"size:32;not null;default:mirror" json:"mode"`
	ScheduleIntervalMinutes int        `gorm:"not null;default:0" json:"schedule_interval_minutes"`
	Remark                  string     `gorm:"size:512" json:"remark"`
	Running                 int        `gorm:"not null;default:0" json:"running"`
	LastRunAt               *time.Time `json:"last_run_at"`
	LastStatus              string     `gorm:"size:32" json:"last_status"`
	LastError               string     `gorm:"type:text" json:"last_error"`
	LastStats               string     `gorm:"type:text" json:"last_stats"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

func (StorageSync) TableName() string { return "storage_syncs" }

func (s StorageSync) IsEnabled() bool { return s.Enabled != 0 }

// UploadSession tracks resumable chunked uploads.
type UploadSession struct {
	ID          string    `gorm:"size:36;primaryKey" json:"id"`
	UserID      uint      `gorm:"index;not null" json:"user_id"`
	StorageID   uint      `gorm:"index;not null" json:"storage_id"`
	TargetPath  string    `gorm:"size:512;not null" json:"target_path"`
	FileName    string    `gorm:"size:255;not null" json:"file_name"`
	FileSize    int64     `gorm:"not null" json:"file_size"`
	ChunkSize   int64     `gorm:"not null" json:"chunk_size"`
	TotalChunks int       `gorm:"not null" json:"total_chunks"`
	Fingerprint string    `gorm:"size:128;index;not null" json:"fingerprint"`
	Status      string    `gorm:"size:32;not null;default:active" json:"status"` // active|completed|aborted
	ExpiresAt   time.Time `gorm:"index;not null" json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (UploadSession) TableName() string { return "upload_sessions" }

