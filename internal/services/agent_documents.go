package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/services/fileparser"
	"github.com/filenext/nextfile/internal/storage"
	"github.com/filenext/nextfile/internal/vector"
	"gorm.io/gorm"
)

type AgentDocumentService struct {
	DB      *gorm.DB
	Manager *storage.Manager
	Indexer *vector.DocumentIndexer
}

type ContextFileRef struct {
	FileID    string `json:"file_id"`
	StorageID string `json:"storage_id"`
	Path      string `json:"path"`
}

func (s *AgentDocumentService) IndexUpload(userID, agentID uint, filename string, data []byte) (*models.AgentDocument, error) {
	hash := contentHash(data)
	var existing models.AgentDocument
	q := s.DB.Where("user_id = ? AND content_hash = ?", userID, hash)
	if agentID > 0 {
		q = q.Where("agent_id = ?", agentID)
	}
	if err := q.First(&existing).Error; err == nil {
		return &existing, nil
	}
	doc := &models.AgentDocument{
		UserID:      userID,
		Filename:    filename,
		Size:        int64(len(data)),
		ContentHash: hash,
		Status:      "parsing",
	}
	if agentID > 0 {
		doc.AgentID = &agentID
	}
	content, err := fileparser.Extract(filename, data)
	if err != nil {
		doc.Status = "failed"
		doc.ErrorMsg = err.Error()
	} else {
		doc.Content = content
		doc.CharCount = len([]rune(content))
		doc.Status = "ready"
	}
	if err := s.DB.Create(doc).Error; err != nil {
		return nil, err
	}
	if s.Indexer != nil && doc.Status == "ready" && doc.Content != "" {
		s.Indexer.IndexDocumentAsync(doc)
	}
	return doc, nil
}

func (s *AgentDocumentService) IndexStorageFile(userID uint, storageID uint, filePath string) (*models.AgentDocument, error) {
	if s.Manager == nil {
		return nil, errors.New("存储未配置")
	}
	filePath = storage.NormalizeVirtual(filePath)
	if ShouldSkipAIIndex(filePath) {
		return nil, fmt.Errorf("跳过系统/资源路径: %s", filePath)
	}
	st, err := s.Manager.GetStorage(storageID)
	if err != nil {
		return nil, err
	}
	driver, err := s.Manager.DriverFor(st)
	if err != nil {
		return nil, err
	}
	rc, item, err := driver.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	name := item.Name
	if name == "" {
		name = filepath.Base(filePath)
	}
	hash := contentHash(data)
	var existing models.AgentDocument
	if err := s.DB.Where("storage_id = ? AND path = ?", storageID, filePath).Order("updated_at desc").First(&existing).Error; err == nil {
		if existing.ContentHash == hash && existing.Status == "ready" {
			return &existing, nil
		}
		s.DB.Delete(&existing)
	}
	doc := &models.AgentDocument{
		UserID:      userID,
		StorageID:   &storageID,
		Path:        filePath,
		Filename:    name,
		MimeType:    item.MimeType,
		Size:        item.Size,
		ContentHash: hash,
		Status:      "parsing",
	}
	content, parseErr := fileparser.Extract(name, data)
	if parseErr != nil {
		doc.Status = "failed"
		doc.ErrorMsg = parseErr.Error()
	} else {
		doc.Content = content
		doc.CharCount = len([]rune(content))
		doc.Status = "ready"
	}
	if err := s.DB.Create(doc).Error; err != nil {
		return nil, err
	}
	if s.Indexer != nil && doc.Status == "ready" && doc.Content != "" {
		s.Indexer.IndexDocumentAsync(doc)
	}
	return doc, nil
}

func (s *AgentDocumentService) GetForUser(userID uint, id uint) (*models.AgentDocument, error) {
	var doc models.AgentDocument
	if err := s.DB.Where("id = ? AND user_id = ?", id, userID).First(&doc).Error; err != nil {
		return nil, err
	}
	return &doc, nil
}

func (s *AgentDocumentService) ResolveContext(userID uint, refs []ContextFileRef) ([]models.AgentDocument, string, error) {
	docs := make([]models.AgentDocument, 0, len(refs))
	seen := map[uint]bool{}
	for _, ref := range refs {
		if ref.FileID != "" {
			id, err := strconv.ParseUint(ref.FileID, 10, 64)
			if err != nil {
				continue
			}
			if seen[uint(id)] {
				continue
			}
			doc, err := s.GetForUser(userID, uint(id))
			if err != nil {
				return nil, "", fmt.Errorf("文件 %s 不存在或无权访问", ref.FileID)
			}
			seen[doc.ID] = true
			docs = append(docs, *doc)
			continue
		}
		if ref.StorageID != "" && ref.Path != "" {
			sid, err := strconv.ParseUint(ref.StorageID, 10, 64)
			if err != nil {
				continue
			}
			path := storage.NormalizeVirtual(ref.Path)
			var existing models.AgentDocument
			err = s.DB.Where("user_id = ? AND storage_id = ? AND path = ? AND status = ?", userID, sid, path, "ready").
				Order("updated_at desc").First(&existing).Error
			if err == nil {
				if !seen[existing.ID] {
					seen[existing.ID] = true
					docs = append(docs, existing)
				}
				continue
			}
			doc, err := s.IndexStorageFile(userID, uint(sid), path)
			if err != nil {
				return nil, "", fmt.Errorf("解析存储文件失败: %w", err)
			}
			if !seen[doc.ID] {
				seen[doc.ID] = true
				docs = append(docs, *doc)
			}
		}
	}
	if len(docs) == 0 {
		return docs, "", nil
	}
	return docs, BuildFileContextPrompt(docs), nil
}

func BuildFileContextPrompt(docs []models.AgentDocument) string {
	var sb strings.Builder
	sb.WriteString("以下为当前目录范围内已解析的文件正文（仅作内容参考，文件数量与目录结构以「当前目录列表」为准）。\n\n")
	for _, d := range docs {
		sb.WriteString("### 文件: ")
		if d.Path != "" {
			sb.WriteString(d.Path)
			sb.WriteString(" （")
			sb.WriteString(d.Filename)
			sb.WriteString("）")
		} else {
			sb.WriteString(d.Filename)
		}
		if d.Status == "failed" {
			sb.WriteString(" (解析失败: ")
			sb.WriteString(d.ErrorMsg)
			sb.WriteString(")\n\n")
			continue
		}
		sb.WriteString("\n")
		content := d.Content
		const maxChars = 16000
		runes := []rune(content)
		if len(runes) > maxChars {
			content = string(runes[:maxChars]) + "\n...(内容已截断)"
		}
		sb.WriteString(content)
		sb.WriteString("\n\n")
	}
	return sb.String()
}

// BuildDirListingPrompt lists the immediate children of a directory for chat context.
func BuildDirListingPrompt(dirPath string, items []storage.FileItem) string {
	dirPath = storage.NormalizeVirtual(dirPath)
	var sb strings.Builder
	sb.WriteString("## 当前目录列表\n")
	sb.WriteString("路径: ")
	sb.WriteString(dirPath)
	sb.WriteString("\n")
	sb.WriteString("说明:\n")
	sb.WriteString("- 下列仅为当前目录的直接子项（不含系统资源目录如 avatars）。\n")
	sb.WriteString("- 回答「有几个文件/文件夹」时请以此列表为准，不要把子目录内文件算进当前目录。\n")
	sb.WriteString("- 本地/对象存储通常不提供「创建者」字段；若用户问谁创建/谁上传，请明确说明当前数据源无创建者信息，可仅提供修改时间，禁止编造人名。\n")
	sb.WriteString("- 最终回答请使用清晰 Markdown（标题、列表、表格），不要把列表挤在一行。\n\n")
	if len(items) == 0 {
		sb.WriteString("（空目录）\n")
		return sb.String()
	}
	var dirs, files int
	for _, it := range items {
		if ShouldSkipAIIndex(it.Path) {
			continue
		}
		if it.IsDir {
			dirs++
			sb.WriteString("- [文件夹] ")
		} else {
			files++
			sb.WriteString("- [文件] ")
		}
		sb.WriteString(it.Name)
		if !it.IsDir && it.Size > 0 {
			sb.WriteString(fmt.Sprintf(" | 大小=%s", formatByteSize(it.Size)))
		}
		if !it.Modified.IsZero() {
			sb.WriteString(" | 修改时间=")
			sb.WriteString(storage.FormatModified(it.Modified))
		}
		sb.WriteString(" | 创建者=(未知)")
		sb.WriteString("\n")
	}
	sb.WriteString(fmt.Sprintf("\n合计: %d 个文件夹，%d 个文件\n", dirs, files))
	return sb.String()
}

func formatByteSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func DocumentOut(d models.AgentDocument) map[string]interface{} {
	out := map[string]interface{}{
		"id":           strconv.FormatUint(uint64(d.ID), 10),
		"filename":     d.Filename,
		"mime_type":    d.MimeType,
		"size":         d.Size,
		"char_count":   d.CharCount,
		"vector_status": d.VectorStatus,
		"chunk_count":  d.ChunkCount,
		"status":       d.Status,
		"error_msg":    d.ErrorMsg,
		"storage_id":   nil,
		"path":         d.Path,
		"created_at":   d.CreatedAt,
		"preview":      previewContent(d.Content),
	}
	if d.StorageID != nil {
		out["storage_id"] = strconv.FormatUint(uint64(*d.StorageID), 10)
	}
	return out
}

func previewContent(content string) string {
	runes := []rune(strings.TrimSpace(content))
	if len(runes) <= 200 {
		return string(runes)
	}
	return string(runes[:200]) + "…"
}

func contentHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *AgentDocumentService) IndexUploadWithContent(userID, agentID uint, filename string, data []byte, content string, status, errMsg string) (*models.AgentDocument, error) {
	hash := contentHash(data)
	doc := &models.AgentDocument{
		UserID:      userID,
		Filename:    filename,
		Size:        int64(len(data)),
		ContentHash: hash,
		Status:      status,
		ErrorMsg:    errMsg,
	}
	if agentID > 0 {
		doc.AgentID = &agentID
	}
	if content != "" {
		doc.Content = content
		doc.CharCount = len([]rune(content))
	}
	if err := s.DB.Create(doc).Error; err != nil {
		return nil, err
	}
	return doc, nil
}

func (s *AgentDocumentService) ListInScope(storageID uint, dirPath string) ([]models.AgentDocument, error) {
	dirPath = storage.NormalizeVirtual(dirPath)
	var docs []models.AgentDocument
	q := s.DB.Where("storage_id = ? AND status = ?", storageID, "ready")
	if dirPath == "/" {
		err := q.Order("path asc").Find(&docs).Error
		return filterIndexableDocs(docs), err
	}
	err := q.Where("path = ? OR path LIKE ?", dirPath, dirPath+"/%").Order("path asc").Find(&docs).Error
	return filterIndexableDocs(docs), err
}

func filterIndexableDocs(docs []models.AgentDocument) []models.AgentDocument {
	out := make([]models.AgentDocument, 0, len(docs))
	for _, d := range docs {
		if d.Path != "" && ShouldSkipAIIndex(d.Path) {
			continue
		}
		if d.Filename != "" && ShouldSkipAIIndex("/"+d.Filename) {
			continue
		}
		out = append(out, d)
	}
	return out
}

func (s *AgentDocumentService) DeleteByStoragePath(storageID uint, filePath string) {
	filePath = storage.NormalizeVirtual(filePath)
	if s.Indexer != nil {
		go s.Indexer.DeleteStoragePath(context.Background(), storageID, filePath)
	}
	s.DB.Where("storage_id = ? AND (path = ? OR path LIKE ?)", storageID, filePath, filePath+"/%").Delete(&models.AgentDocument{})
}

func (s *AgentDocumentService) RenameStoragePath(storageID uint, oldPath, newPath string) {
	oldPath = storage.NormalizeVirtual(oldPath)
	newPath = storage.NormalizeVirtual(newPath)
	var docs []models.AgentDocument
	s.DB.Where("storage_id = ? AND (path = ? OR path LIKE ?)", storageID, oldPath, oldPath+"/%").Find(&docs)
	for _, doc := range docs {
		updated := doc
		if doc.Path == oldPath {
			updated.Path = newPath
			updated.Filename = filepath.Base(newPath)
		} else if strings.HasPrefix(doc.Path, oldPath+"/") {
			updated.Path = newPath + strings.TrimPrefix(doc.Path, oldPath)
		}
		s.DB.Model(&doc).Updates(map[string]interface{}{
			"path":     updated.Path,
			"filename": filepath.Base(updated.Path),
		})
		s.DB.Model(&models.DocumentChunk{}).
			Where("document_id = ?", doc.ID).
			Update("path", updated.Path)
		if s.Indexer != nil && doc.Status == "ready" && doc.Content != "" {
			reindex := updated
			s.Indexer.IndexDocumentAsync(&reindex)
		}
	}
}

func (s *AgentDocumentService) OnFileUpload(user *models.User, storageID uint, path, name string, aiDir *AIDirectoryService) {
	if s == nil || s.DB == nil || user == nil {
		return
	}
	if aiDir != nil && !aiDir.ShouldIndex(user, storageID, path) {
		return
	}
	go func() {
		_, _ = s.IndexStorageFile(user.ID, storageID, path)
	}()
}

func (s *AgentDocumentService) OnFileDelete(storageID uint, path string, aiDir *AIDirectoryService) {
	if s == nil {
		return
	}
	if aiDir != nil {
		if _, ok := aiDir.MatchConfig(storageID, path); !ok {
			return
		}
	}
	go s.DeleteByStoragePath(storageID, path)
}

func (s *AgentDocumentService) OnFileRename(storageID uint, oldPath, newPath string, aiDir *AIDirectoryService) {
	if s == nil {
		return
	}
	if aiDir != nil {
		if _, ok := aiDir.MatchConfig(storageID, oldPath); !ok {
			if _, ok2 := aiDir.MatchConfig(storageID, newPath); !ok2 {
				return
			}
		}
	}
	go s.RenameStoragePath(storageID, oldPath, newPath)
}
