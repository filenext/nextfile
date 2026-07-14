package services

import (
	"errors"
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/storage"
	"gorm.io/gorm"
)

type AIDirectoryService struct {
	DB   *gorm.DB
	Perm *PermissionService
	Docs *AgentDocumentService
}

func (s *AIDirectoryService) MatchConfig(storageID uint, filePath string) (*models.AIDirectoryConfig, bool) {
	if s == nil || s.DB == nil {
		return nil, false
	}
	filePath = storage.NormalizeVirtual(filePath)
	var configs []models.AIDirectoryConfig
	s.DB.Where("storage_id = ? AND enabled = ?", storageID, 1).Find(&configs)
	var best *models.AIDirectoryConfig
	bestLen := -1
	for i := range configs {
		cfg := &configs[i]
		dirPath := storage.NormalizeVirtual(cfg.Path)
		if dirPath == "/" {
			if best == nil || len(dirPath) > bestLen {
				best = cfg
				bestLen = len(dirPath)
			}
			continue
		}
		if filePath == dirPath || strings.HasPrefix(filePath, dirPath+"/") {
			if len(dirPath) > bestLen {
				best = cfg
				bestLen = len(dirPath)
			}
		}
	}
	if best == nil {
		return nil, false
	}
	return best, true
}

func (s *AIDirectoryService) ShouldIndex(user *models.User, storageID uint, filePath string) bool {
	if user == nil || s == nil {
		return false
	}
	cfg, ok := s.MatchConfig(storageID, filePath)
	if !ok || cfg == nil {
		return false
	}
	dirPath := storage.NormalizeVirtual(cfg.Path)
	if !s.Perm.Can(*user, storageID, dirPath, PermUseAI) {
		return false
	}
	return s.Perm.Can(*user, storageID, filePath, PermRead)
}

func (s *AIDirectoryService) CanUseAI(user models.User, storageID uint, dirPath string) bool {
	cfg, ok := s.MatchConfig(storageID, dirPath)
	if !ok || cfg == nil {
		return false
	}
	checkPath := storage.NormalizeVirtual(cfg.Path)
	return s.Perm.Can(user, storageID, checkPath, PermUseAI) && s.Perm.Can(user, storageID, dirPath, PermRead)
}

func (s *AIDirectoryService) Status(user models.User, storageID uint, dirPath string) map[string]interface{} {
	dirPath = storage.NormalizeVirtual(dirPath)
	cfg, ok := s.MatchConfig(storageID, dirPath)
	if !ok {
		out := map[string]interface{}{
			"enabled":    false,
			"storage_id": strconv.FormatUint(uint64(storageID), 10),
			"path":       dirPath,
		}
		if s.Docs != nil && s.Docs.Indexer != nil {
			for k, v := range s.Docs.Indexer.Status() {
				out[k] = v
			}
		}
		return out
	}
	canUse := s.CanUseAI(user, storageID, dirPath)
	var docCount int64
	s.DB.Model(&models.AgentDocument{}).
		Where("storage_id = ? AND path LIKE ? AND status = ?", storageID, scopeLike(dirPath), "ready").
		Count(&docCount)
	out := map[string]interface{}{
		"enabled":     cfg.IsEnabled() && canUse,
		"configured":  true,
		"can_use":     canUse,
		"storage_id":  strconv.FormatUint(uint64(storageID), 10),
		"path":        dirPath,
		"ai_path":     cfg.Path,
		"agent_id":    strconv.FormatUint(uint64(cfg.AgentID), 10),
		"doc_count":   docCount,
		"inherit":     cfg.Inherit != 0,
	}
	if s.Docs != nil && s.Docs.Indexer != nil {
		for k, v := range s.Docs.Indexer.Status() {
			out[k] = v
		}
	}
	return out
}

func scopeLike(dirPath string) string {
	dirPath = storage.NormalizeVirtual(dirPath)
	if dirPath == "/" {
		return "/%"
	}
	return dirPath + "/%"
}

func (s *AIDirectoryService) Upsert(storageID uint, dirPath string, agentID uint, enabled, inherit bool) (*models.AIDirectoryConfig, error) {
	dirPath = storage.NormalizeVirtual(dirPath)
	if dirPath == "" {
		dirPath = "/"
	}
	en := 1
	if !enabled {
		en = 0
	}
	in := 1
	if !inherit {
		in = 0
	}
	var cfg models.AIDirectoryConfig
	err := s.DB.Where("storage_id = ? AND path = ?", storageID, dirPath).First(&cfg).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		cfg = models.AIDirectoryConfig{
			StorageID: storageID,
			Path:      dirPath,
			AgentID:   agentID,
			Enabled:   en,
			Inherit:   in,
		}
		if err := s.DB.Create(&cfg).Error; err != nil {
			return nil, err
		}
		go s.reindexDir(0, storageID, dirPath)
		return &cfg, nil
	}
	if err != nil {
		return nil, err
	}
	cfg.AgentID = agentID
	cfg.Enabled = en
	cfg.Inherit = in
	if err := s.DB.Save(&cfg).Error; err != nil {
		return nil, err
	}
	if enabled {
		go s.reindexDir(0, storageID, dirPath)
	}
	return &cfg, nil
}

func (s *AIDirectoryService) Delete(id uint) error {
	return s.DB.Delete(&models.AIDirectoryConfig{}, id).Error
}

func (s *AIDirectoryService) List() ([]models.AIDirectoryConfig, error) {
	var items []models.AIDirectoryConfig
	err := s.DB.Order("storage_id asc, path asc").Find(&items).Error
	return items, err
}

func (s *AIDirectoryService) Reindex(storageID uint, dirPath string) error {
	if s.Docs == nil || s.Docs.Manager == nil {
		return errors.New("文档服务未配置")
	}
	dirPath = storage.NormalizeVirtual(dirPath)
	if dirPath == "" {
		dirPath = "/"
	}
	go s.reindexDir(0, storageID, dirPath)
	return nil
}

func (s *AIDirectoryService) reindexDir(userID, storageID uint, dirPath string) {
	if s.Docs == nil || s.Docs.Manager == nil {
		return
	}
	st, err := s.Docs.Manager.GetStorage(storageID)
	if err != nil {
		return
	}
	driver, err := s.Docs.Manager.DriverFor(st)
	if err != nil {
		return
	}
	s.walkIndex(userID, storageID, driver, dirPath)
}

func (s *AIDirectoryService) walkIndex(userID, storageID uint, driver storage.Driver, dirPath string) {
	items, err := driver.List(storage.NormalizeVirtual(dirPath))
	if err != nil {
		return
	}
	for _, item := range items {
		if ShouldSkipAIIndex(item.Path) {
			continue
		}
		if item.IsDir {
			s.walkIndex(userID, storageID, driver, item.Path)
			continue
		}
		_, _ = s.Docs.IndexStorageFile(userID, storageID, item.Path)
	}
}

func ConfigOut(c models.AIDirectoryConfig) map[string]interface{} {
	return map[string]interface{}{
		"id":          strconv.FormatUint(uint64(c.ID), 10),
		"storage_id":  strconv.FormatUint(uint64(c.StorageID), 10),
		"path":        c.Path,
		"agent_id":    strconv.FormatUint(uint64(c.AgentID), 10),
		"enabled":     c.IsEnabled(),
		"inherit":     c.Inherit != 0,
		"created_at":  c.CreatedAt,
		"updated_at":  c.UpdatedAt,
	}
}
