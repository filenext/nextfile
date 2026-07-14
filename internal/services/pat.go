package services

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/filenext/nextfile/internal/storage"
	"gorm.io/gorm"
)

const TokenPrefixTag = "nf_"

var (
	ErrTokenNotFound   = errors.New("令牌不存在")
	ErrTokenDisabled   = errors.New("令牌已禁用")
	ErrTokenExpired    = errors.New("令牌已过期")
	ErrTokenInvalid    = errors.New("令牌无效")
	ErrTokenOverPrivileged = errors.New("令牌权限超出用户能力上限")
	ErrTokenBadScope   = errors.New("目录范围超出用户可访问挂载")
)

type TokenConstraints struct {
	TokenID  uint
	PermMask int
	Scopes   []models.TokenScope
}

type PATService struct {
	DB   *gorm.DB
	Perm *PermissionService
}

func NewPATService(db *gorm.DB, perm *PermissionService) *PATService {
	return &PATService{DB: db, Perm: perm}
}

func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func IsPAT(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), TokenPrefixTag)
}

func generateRawToken() (raw, prefix, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	raw = TokenPrefixTag + hex.EncodeToString(b)
	prefix = raw
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	hash = HashToken(raw)
	return raw, prefix, hash, nil
}

func encodeScopes(scopes []models.TokenScope) (string, error) {
	if scopes == nil {
		scopes = []models.TokenScope{}
	}
	b, err := json.Marshal(scopes)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func DecodeScopes(raw string) []models.TokenScope {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []models.TokenScope
	if json.Unmarshal([]byte(raw), &out) != nil {
		return nil
	}
	return out
}

// UserMaxMask 用户在声明 scopes（或全部挂载）上的权限并集上界。
func (s *PATService) UserMaxMask(user models.User, scopes []models.TokenScope) int {
	if user.IsAdmin() {
		return PermAll
	}
	mask := 0
	if len(scopes) == 0 {
		for _, sid := range s.Perm.AccessibleStorageIDs(user) {
			mount := s.Perm.MountForUser(user, sid)
			root := "/"
			if mount != nil {
				root = mount.RootPath
			}
			mask |= s.Perm.EffectiveMask(user, sid, root)
		}
		return mask
	}
	for _, sc := range scopes {
		mask |= s.Perm.EffectiveMask(user, sc.StorageID, sc.Path)
	}
	return mask
}

func (s *PATService) validateScopes(user models.User, scopes []models.TokenScope) error {
	for i := range scopes {
		scopes[i].Path = storage.NormalizeVirtual(scopes[i].Path)
		mount := s.Perm.MountForUser(user, scopes[i].StorageID)
		if mount == nil && !user.IsAdmin() {
			return ErrTokenBadScope
		}
		root := "/"
		if mount != nil {
			root = mount.RootPath
		}
		if !PathWithin(root, scopes[i].Path) {
			return ErrTokenBadScope
		}
		if s.Perm.EffectiveMask(user, scopes[i].StorageID, scopes[i].Path) == 0 && !user.IsAdmin() {
			return ErrTokenBadScope
		}
	}
	return nil
}

func PathWithin(root, target string) bool {
	return pathWithin(root, target)
}

// ClampPermMask 强制 token.perm_mask &= userMax；若请求含越权位则返回错误。
func (s *PATService) ClampPermMask(user models.User, scopes []models.TokenScope, requested int) (int, error) {
	maxMask := s.UserMaxMask(user, scopes)
	if requested == 0 {
		return maxMask, nil
	}
	if requested&^maxMask != 0 {
		return 0, fmt.Errorf("%w: %v", ErrTokenOverPrivileged, PermNames(requested&^maxMask))
	}
	return requested & maxMask, nil
}

type CreateTokenInput struct {
	Name      string
	PermMask  int
	Scopes    []models.TokenScope
	ExpiresAt *time.Time
	CreatedBy *uint
}

func (s *PATService) Create(user models.User, in CreateTokenInput) (*models.PersonalAccessToken, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, "", errors.New("名称不能为空")
	}
	scopes := in.Scopes
	if scopes == nil {
		scopes = []models.TokenScope{}
	}
	if err := s.validateScopes(user, scopes); err != nil {
		return nil, "", err
	}
	mask, err := s.ClampPermMask(user, scopes, in.PermMask)
	if err != nil {
		return nil, "", err
	}
	raw, prefix, hash, err := generateRawToken()
	if err != nil {
		return nil, "", err
	}
	scopesJSON, err := encodeScopes(scopes)
	if err != nil {
		return nil, "", err
	}
	row := models.PersonalAccessToken{
		UserID:      user.ID,
		Name:        name,
		TokenPrefix: prefix,
		TokenHash:   hash,
		PermMask:    mask,
		ScopesJSON:  scopesJSON,
		Enabled:     1,
		ExpiresAt:   in.ExpiresAt,
		CreatedBy:   in.CreatedBy,
	}
	if err := s.DB.Create(&row).Error; err != nil {
		return nil, "", err
	}
	return &row, raw, nil
}

func (s *PATService) ListForUser(userID uint) ([]models.PersonalAccessToken, error) {
	var rows []models.PersonalAccessToken
	err := s.DB.Where("user_id = ?", userID).Order("id desc").Find(&rows).Error
	return rows, err
}

func (s *PATService) GetOwned(userID, tokenID uint) (*models.PersonalAccessToken, error) {
	var row models.PersonalAccessToken
	if err := s.DB.Where("id = ? AND user_id = ?", tokenID, userID).First(&row).Error; err != nil {
		return nil, ErrTokenNotFound
	}
	return &row, nil
}

type UpdateTokenInput struct {
	Name      *string
	Enabled   *bool
	PermMask  *int
	Scopes    *[]models.TokenScope
	ExpiresAt **time.Time
}

func (s *PATService) Update(user models.User, tokenID uint, in UpdateTokenInput) (*models.PersonalAccessToken, error) {
	row, err := s.GetOwned(user.ID, tokenID)
	if err != nil {
		return nil, err
	}
	scopes := DecodeScopes(row.ScopesJSON)
	mask := row.PermMask
	if in.Scopes != nil {
		scopes = *in.Scopes
		if scopes == nil {
			scopes = []models.TokenScope{}
		}
		if err := s.validateScopes(user, scopes); err != nil {
			return nil, err
		}
	}
	if in.PermMask != nil {
		mask = *in.PermMask
	}
	// 更新时同样不可越权；允许进一步收紧
	clamped, err := s.ClampPermMask(user, scopes, mask)
	if err != nil {
		return nil, err
	}
	if clamped|row.PermMask != row.PermMask && in.PermMask != nil {
		// 不可扩大超出原令牌（且已对用户上限 clamp）；若高于原 mask 则拦
		if clamped&^row.PermMask != 0 {
			return nil, errors.New("只能收紧令牌权限，不能扩大")
		}
	}
	updates := map[string]interface{}{"perm_mask": clamped}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			return nil, errors.New("名称不能为空")
		}
		updates["name"] = name
	}
	if in.Enabled != nil {
		if *in.Enabled {
			updates["enabled"] = 1
		} else {
			updates["enabled"] = 0
		}
	}
	if in.Scopes != nil {
		scopesJSON, err := encodeScopes(scopes)
		if err != nil {
			return nil, err
		}
		updates["scopes_json"] = scopesJSON
	}
	if in.ExpiresAt != nil {
		updates["expires_at"] = *in.ExpiresAt
	}
	if err := s.DB.Model(row).Updates(updates).Error; err != nil {
		return nil, err
	}
	return s.GetOwned(user.ID, tokenID)
}

func (s *PATService) Delete(userID, tokenID uint) error {
	res := s.DB.Where("id = ? AND user_id = ?", tokenID, userID).Delete(&models.PersonalAccessToken{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrTokenNotFound
	}
	return nil
}

func (s *PATService) Authenticate(raw string) (*models.User, *TokenConstraints, error) {
	raw = strings.TrimSpace(raw)
	if !IsPAT(raw) {
		return nil, nil, ErrTokenInvalid
	}
	if !settings.LoadGateway(s.DB).PersonalTokensEnabled {
		return nil, nil, ErrTokenDisabled
	}
	hash := HashToken(raw)
	var row models.PersonalAccessToken
	if err := s.DB.Where("token_hash = ?", hash).First(&row).Error; err != nil {
		return nil, nil, ErrTokenInvalid
	}
	if row.Enabled == 0 {
		return nil, nil, ErrTokenDisabled
	}
	if row.ExpiresAt != nil && row.ExpiresAt.Before(time.Now()) {
		return nil, nil, ErrTokenExpired
	}
	var user models.User
	if err := s.DB.First(&user, row.UserID).Error; err != nil {
		return nil, nil, ErrTokenInvalid
	}
	if user.Disabled != 0 {
		return nil, nil, ErrTokenDisabled
	}
	now := time.Now()
	_ = s.DB.Model(&row).Update("last_used_at", now)
	return &user, &TokenConstraints{
		TokenID:  row.ID,
		PermMask: row.PermMask,
		Scopes:   DecodeScopes(row.ScopesJSON),
	}, nil
}

// PathInScope scopes 为空则允许用户可访问的全部挂载；否则 path 须落在某一 scope 子树内。
func PathInScope(scopes []models.TokenScope, storageID uint, path string) bool {
	if len(scopes) == 0 {
		return true
	}
	path = storage.NormalizeVirtual(path)
	for _, sc := range scopes {
		if sc.StorageID != storageID {
			continue
		}
		if pathWithin(sc.Path, path) {
			return true
		}
	}
	return false
}

// CanWithToken 生效公式：PathInScope ∧ (UserMask ∩ TokenMask)
func (p *PermissionService) CanWithToken(user models.User, storageID uint, path string, bit int, tc *TokenConstraints) bool {
	if tc == nil {
		return p.Can(user, storageID, path, bit)
	}
	if !PathInScope(tc.Scopes, storageID, path) {
		return false
	}
	userMask := p.EffectiveMask(user, storageID, path)
	if user.IsAdmin() {
		userMask = PermAll
	}
	// 封闭式区域仍尊重 Can
	if !p.Can(user, storageID, path, bit) {
		return false
	}
	return (userMask & tc.PermMask & bit) == bit
}

func TokenView(row models.PersonalAccessToken) map[string]interface{} {
	return map[string]interface{}{
		"id":           row.ID,
		"name":         row.Name,
		"token_prefix": row.TokenPrefix,
		"perm_mask":    row.PermMask,
		"perm_names":   PermNames(row.PermMask),
		"scopes":       DecodeScopes(row.ScopesJSON),
		"enabled":      row.Enabled != 0,
		"expires_at":   row.ExpiresAt,
		"last_used_at": row.LastUsedAt,
		"created_by":   row.CreatedBy,
		"created_at":   row.CreatedAt,
	}
}
