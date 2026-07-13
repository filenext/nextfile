package services

import (
	"fmt"
	"sync"
	"time"
)

// OfficePresence 记录某文件当前在线编辑者（内存，短心跳）。
type OfficePresence struct {
	UserID    uint      `json:"user_id"`
	Username  string    `json:"username"`
	RealName  string    `json:"real_name,omitempty"`
	Color     string    `json:"color"`
	Cursor    string    `json:"cursor,omitempty"` // 如 Sheet1!B12 / 第 3 页
	UpdatedAt time.Time `json:"updated_at"`
}

type officePresenceKey struct {
	StorageID uint
	Path      string
}

type officePresenceEntry struct {
	UserID    uint
	Username  string
	RealName  string
	Color     string
	Cursor    string
	UpdatedAt time.Time
}

var (
	officePresenceMu sync.Mutex
	officePresence   = map[officePresenceKey]map[uint]*officePresenceEntry{}
	officeColors     = []string{
		"#2563eb", "#db2777", "#059669", "#d97706", "#7c3aed",
		"#0891b2", "#e11d48", "#4f46e5", "#0d9488", "#ea580c",
	}
)

const officePresenceTTL = 45 * time.Second

func officePresenceKeyOf(storageID uint, path string) officePresenceKey {
	return officePresenceKey{StorageID: storageID, Path: path}
}

func colorForUser(userID uint) string {
	return officeColors[int(userID)%len(officeColors)]
}

// TouchOfficePresence 加入或刷新心跳；cursor 空则保留原值。
func TouchOfficePresence(storageID uint, path string, userID uint, username, realName, cursor string) {
	officePresenceMu.Lock()
	defer officePresenceMu.Unlock()
	key := officePresenceKeyOf(storageID, path)
	m := officePresence[key]
	if m == nil {
		m = map[uint]*officePresenceEntry{}
		officePresence[key] = m
	}
	e := m[userID]
	if e == nil {
		e = &officePresenceEntry{
			UserID:   userID,
			Username: username,
			RealName: realName,
			Color:    colorForUser(userID),
		}
		m[userID] = e
	}
	e.Username = username
	e.RealName = realName
	e.UpdatedAt = time.Now()
	if cursor != "" {
		e.Cursor = cursor
	}
}

// LeaveOfficePresence 离开编辑。
func LeaveOfficePresence(storageID uint, path string, userID uint) {
	officePresenceMu.Lock()
	defer officePresenceMu.Unlock()
	key := officePresenceKeyOf(storageID, path)
	m := officePresence[key]
	if m == nil {
		return
	}
	delete(m, userID)
	if len(m) == 0 {
		delete(officePresence, key)
	}
}

// ListOfficePresence 返回未过期的在线编辑者。
func ListOfficePresence(storageID uint, path string) []OfficePresence {
	officePresenceMu.Lock()
	defer officePresenceMu.Unlock()
	pruneOfficePresenceLocked()
	key := officePresenceKeyOf(storageID, path)
	m := officePresence[key]
	out := make([]OfficePresence, 0, len(m))
	for _, e := range m {
		name := e.RealName
		if name == "" {
			name = e.Username
		}
		out = append(out, OfficePresence{
			UserID:    e.UserID,
			Username:  e.Username,
			RealName:  name,
			Color:     e.Color,
			Cursor:    e.Cursor,
			UpdatedAt: e.UpdatedAt,
		})
	}
	return out
}

// ListOfficePresenceBatch 批量查询多个路径的在线人数（文件列表角标）。
func ListOfficePresenceBatch(storageID uint, paths []string) map[string][]OfficePresence {
	officePresenceMu.Lock()
	defer officePresenceMu.Unlock()
	pruneOfficePresenceLocked()
	out := make(map[string][]OfficePresence, len(paths))
	for _, p := range paths {
		key := officePresenceKeyOf(storageID, p)
		m := officePresence[key]
		if len(m) == 0 {
			continue
		}
		list := make([]OfficePresence, 0, len(m))
		for _, e := range m {
			name := e.RealName
			if name == "" {
				name = e.Username
			}
			list = append(list, OfficePresence{
				UserID:    e.UserID,
				Username:  e.Username,
				RealName:  name,
				Color:     e.Color,
				Cursor:    e.Cursor,
				UpdatedAt: e.UpdatedAt,
			})
		}
		out[p] = list
	}
	return out
}

func pruneOfficePresenceLocked() {
	now := time.Now()
	for key, m := range officePresence {
		for uid, e := range m {
			if now.Sub(e.UpdatedAt) > officePresenceTTL {
				delete(m, uid)
			}
		}
		if len(m) == 0 {
			delete(officePresence, key)
		}
	}
}

// PresenceSessionID 便于日志区分。
func PresenceSessionID(storageID uint, path string, userID uint) string {
	return fmt.Sprintf("%d:%s:%d", storageID, path, userID)
}
