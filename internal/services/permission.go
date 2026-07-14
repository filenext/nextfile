package services

import (
	"strings"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/storage"
	"gorm.io/gorm"
)

const (
	PermList      = 1 << 0  // 1
	PermRead      = 1 << 1  // 2
	PermPreview   = 1 << 2  // 4
	PermCreate    = 1 << 3  // 8
	PermMkdir     = 1 << 4  // 16
	PermWrite     = 1 << 5  // 32
	PermRename    = 1 << 6  // 64
	PermDelete    = 1 << 7  // 128
	PermShare     = 1 << 8  // 256
	PermManageACL = 1 << 9  // 512
	PermUseAI     = 1 << 10 // 1024
	PermManage    = 1 << 11 // 2048
	PermEditor    = PermList | PermRead | PermPreview | PermCreate | PermMkdir | PermWrite | PermRename | PermUseAI
	PermViewer    = PermList | PermRead | PermPreview | PermUseAI
	PermAll       = 0xFFFF
)

type MountView struct {
	StorageID uint
	RootPath  string
	PermMask  int
}

type PermissionService struct {
	DB *gorm.DB
}

func NewPermissionService(db *gorm.DB) *PermissionService {
	return &PermissionService{DB: db}
}

func (p *PermissionService) principalIDs(user models.User) []struct {
	Type string
	ID   uint
} {
	out := []struct {
		Type string
		ID   uint
	}{{Type: "user", ID: user.ID}}
	if user.DepartmentID != nil {
		out = append(out, struct {
			Type string
			ID   uint
		}{Type: "department", ID: *user.DepartmentID})
	}
	return out
}

func (p *PermissionService) defaultLocalStorageID() (uint, bool) {
	var st models.Storage
	err := p.DB.Where("enabled = ? AND driver IN ?", 1, []string{"local", ""}).
		Order("id asc").First(&st).Error
	if err != nil {
		return 0, false
	}
	return st.ID, true
}

func (p *PermissionService) implicitUserMount(user models.User, storageID uint) *MountView {
	if user.IsAdmin() {
		return nil
	}
	defaultID, ok := p.defaultLocalStorageID()
	if !ok || defaultID != storageID {
		return nil
	}
	return &MountView{
		StorageID: storageID,
		RootPath:  UserHomePath(user.Username),
		PermMask:  PermEditor,
	}
}

// MountForUser returns the effective mount view for listing storages / navigation.
func (p *PermissionService) MountForUser(user models.User, storageID uint) *MountView {
	if user.IsAdmin() {
		return &MountView{StorageID: storageID, RootPath: "/", PermMask: PermAll}
	}
	if mount := p.findMount(user, storageID); mount != nil {
		return mount
	}
	return p.implicitUserMount(user, storageID)
}

func (p *PermissionService) findMount(user models.User, storageID uint) *MountView {
	if user.IsAdmin() {
		return &MountView{StorageID: storageID, RootPath: "/", PermMask: PermAll}
	}
	var mounts []models.StorageMount
	q := p.DB.Where("storage_id = ?", storageID)
	ids := p.principalIDs(user)
	clauses := make([]string, 0, len(ids))
	args := make([]interface{}, 0, len(ids)*2)
	for _, pr := range ids {
		clauses = append(clauses, "(principal_type = ? AND principal_id = ?)")
		args = append(args, pr.Type, pr.ID)
	}
	q.Where(strings.Join(clauses, " OR "), args...).Find(&mounts)
	if len(mounts) == 0 {
		return p.implicitUserMount(user, storageID)
	}
	best := mounts[0]
	mask := best.PermMask
	root := storage.NormalizeVirtual(best.RootPath)
	for _, m := range mounts[1:] {
		mask |= m.PermMask
		r := storage.NormalizeVirtual(m.RootPath)
		if len(r) < len(root) {
			root = r
		}
	}
	return &MountView{StorageID: storageID, RootPath: root, PermMask: mask}
}

func pathWithin(root, target string) bool {
	root = storage.NormalizeVirtual(root)
	target = storage.NormalizeVirtual(target)
	if root == "/" {
		return true
	}
	return target == root || strings.HasPrefix(target, root+"/")
}

func (p *PermissionService) aclMask(user models.User, storageID uint, path string, base int) int {
	mask := base
	path = storage.NormalizeVirtual(path)
	var entries []models.PathACLEntry
	p.DB.Where("storage_id = ?", storageID).Find(&entries)
	for _, e := range entries {
		if !matchPrincipal(user, e) {
			continue
		}
		ep := storage.NormalizeVirtual(e.Path)
		if path == ep || (e.Inherit != 0 && strings.HasPrefix(path, ep+"/")) {
			mask |= e.PermAllow
			mask &^= e.PermDeny
		}
	}
	return mask
}

func matchPrincipal(user models.User, e models.PathACLEntry) bool {
	if e.PrincipalType == "user" && e.PrincipalID == user.ID {
		return true
	}
	if e.PrincipalType == "department" && user.DepartmentID != nil && e.PrincipalID == *user.DepartmentID {
		return true
	}
	return false
}

func isRestrictiveACLEntry(e models.PathACLEntry) bool {
	if e.PrincipalType != "user" && e.PrincipalType != "department" {
		return false
	}
	return e.PermAllow&(PermList|PermRead|PermPreview) != 0
}

// restrictiveZone checks whether path falls under a「封闭式」ACL 区域（路径上存在针对 user/department 的显式授权）。
func (p *PermissionService) restrictiveZone(user models.User, storageID uint, path string, perm int) (allowed bool, inZone bool) {
	if user.IsAdmin() {
		return true, false
	}
	var entries []models.PathACLEntry
	p.DB.Where("storage_id = ?", storageID).Find(&entries)
	return restrictiveZoneFromEntries(user, path, perm, entries)
}

func restrictiveZoneFromEntries(user models.User, path string, perm int, entries []models.PathACLEntry) (allowed bool, inZone bool) {
	path = storage.NormalizeVirtual(path)
	deepest := ""
	var zoneEntries []models.PathACLEntry
	for _, e := range entries {
		if !isRestrictiveACLEntry(e) {
			continue
		}
		ep := storage.NormalizeVirtual(e.Path)
		covers := path == ep || (e.Inherit != 0 && strings.HasPrefix(path, ep+"/"))
		if !covers {
			continue
		}
		if len(ep) > len(deepest) {
			deepest = ep
			zoneEntries = nil
		}
		if ep == deepest {
			zoneEntries = append(zoneEntries, e)
		}
	}
	if deepest == "" {
		return true, false
	}
	for _, e := range zoneEntries {
		if storage.NormalizeVirtual(e.Path) != deepest {
			continue
		}
		if !matchPrincipal(user, e) {
			continue
		}
		if e.PermDeny&perm != 0 {
			continue
		}
		if e.PermAllow&perm == perm {
			return true, true
		}
	}
	return false, true
}

func (p *PermissionService) EffectiveMask(user models.User, storageID uint, path string) int {
	if user.IsAdmin() {
		return PermAll
	}
	mount := p.findMount(user, storageID)
	if mount == nil {
		return 0
	}
	if !pathWithin(mount.RootPath, path) {
		return 0
	}
	mask := p.aclMask(user, storageID, path, mount.PermMask)
	return mask & mount.PermMask
}

func (p *PermissionService) Can(user models.User, storageID uint, path string, perm int) bool {
	if user.IsAdmin() {
		return true
	}
	if ok, inZone := p.restrictiveZone(user, storageID, path, perm); inZone {
		return ok
	}
	return p.EffectiveMask(user, storageID, path)&perm == perm
}

// FilterVisibleItems returns storage items the user may list under dirPath.
func (p *PermissionService) FilterVisibleItems(user models.User, storageID uint, dirPath string, items []storage.FileItem) []storage.FileItem {
	return p.FilterVisibleItemsWithToken(user, storageID, dirPath, items, nil)
}

func (p *PermissionService) FilterVisibleItemsWithToken(user models.User, storageID uint, dirPath string, items []storage.FileItem, tc *TokenConstraints) []storage.FileItem {
	out := make([]storage.FileItem, 0, len(items))
	for _, item := range items {
		if p.CanWithToken(user, storageID, item.Path, PermList, tc) {
			out = append(out, item)
		}
	}
	return out
}

func (p *PermissionService) CanManageACL(user models.User, storageID uint, path string) bool {
	return user.IsAdmin()
}

func (p *PermissionService) AccessibleStorageIDs(user models.User) []uint {
	if user.IsAdmin() {
		var all []models.Storage
		p.DB.Find(&all)
		ids := make([]uint, 0, len(all))
		for _, s := range all {
			ids = append(ids, s.ID)
		}
		return ids
	}
	ids := map[uint]bool{}
	for _, pr := range p.principalIDs(user) {
		var mounts []models.StorageMount
		p.DB.Where("principal_type = ? AND principal_id = ?", pr.Type, pr.ID).Find(&mounts)
		for _, m := range mounts {
			ids[m.StorageID] = true
		}
	}
	if defaultID, ok := p.defaultLocalStorageID(); ok {
		ids[defaultID] = true
	}
	out := make([]uint, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
}

func PermNames(mask int) []string {
	names := []struct {
		bit int
		n   string
	}{
		{PermList, "list"}, {PermRead, "read"}, {PermPreview, "preview"},
		{PermCreate, "create"}, {PermMkdir, "mkdir"}, {PermWrite, "write"},
		{PermRename, "rename"}, {PermDelete, "delete"}, {PermShare, "share"},
		{PermManageACL, "manage_acl"}, {PermUseAI, "use_ai"}, {PermManage, "manage"},
	}
	out := make([]string, 0)
	for _, item := range names {
		if mask&item.bit != 0 {
			out = append(out, item.n)
		}
	}
	return out
}

type PermPreset struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	PermAllow   int    `json:"perm_allow"`
}

func PermissionPresets() []PermPreset {
	return []PermPreset{
		{ID: "view_only", Label: "仅查看", Description: "浏览、预览与下载", PermAllow: PermViewer},
		{ID: "edit", Label: "允许编辑", Description: "查看 + 上传、新建、重命名", PermAllow: PermEditor},
		{ID: "custom", Label: "自定义", Description: "按需勾选查看、编辑、删除、共享", PermAllow: 0},
	}
}

func CustomPermAllow(view, edit, deletePerm, share bool) int {
	mask := 0
	if view {
		mask |= PermViewer
	}
	if edit {
		mask |= PermCreate | PermMkdir | PermWrite | PermRename
	}
	if deletePerm {
		mask |= PermDelete
	}
	if share {
		mask |= PermShare
	}
	return mask
}
