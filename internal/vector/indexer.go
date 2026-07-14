package vector

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

type DocumentIndexer struct {
	DB       *gorm.DB
	Cfg      *config.Config
	Embedder Embedder
	Store    VectorStore
	mu       sync.Mutex
	lastErr  string
}

func NewDocumentIndexer(db *gorm.DB, cfg *config.Config) *DocumentIndexer {
	idx := &DocumentIndexer{DB: db, Cfg: cfg}
	if cfg.EmbeddingBaseURL != "" {
		idx.Embedder = NewHTTPEmbedder(cfg.EmbeddingBaseURL, cfg.EmbeddingAPIKey, cfg.EmbeddingModel)
	}
	if cfg.MilvusEnabled {
		idx.Store = NewMilvusStore(cfg.MilvusAddress, cfg.MilvusCollection, cfg.EmbeddingDim)
	}
	return idx
}

func (d *DocumentIndexer) Enabled() bool {
	return d != nil && d.Cfg != nil && d.Cfg.VectorEnabled()
}

func (d *DocumentIndexer) Status() map[string]interface{} {
	st := map[string]interface{}{
		"vector_enabled": d.Enabled(),
		"milvus_enabled": d.Cfg != nil && d.Cfg.MilvusEnabled,
		"embedding_ready": d.Embedder != nil && d.Embedder.Ready(),
	}
	if d.lastErr != "" {
		st["last_error"] = d.lastErr
	}
	var chunkCount, pending int64
	if d.DB != nil {
		d.DB.Model(&models.DocumentChunk{}).Count(&chunkCount)
		d.DB.Model(&models.AgentDocument{}).Where("vector_status IN ?", []string{"pending", "failed"}).Count(&pending)
	}
	st["indexed_chunks"] = chunkCount
	st["pending_documents"] = pending
	return st
}

func (d *DocumentIndexer) PingMilvus(ctx context.Context) error {
	if d.Store == nil || !d.Store.Ready() {
		return fmt.Errorf("milvus not configured")
	}
	return d.Store.EnsureCollection(ctx)
}

func (d *DocumentIndexer) IndexDocumentAsync(doc *models.AgentDocument) {
	if doc == nil || doc.Status != "ready" || doc.Content == "" {
		return
	}
	go func() {
		if err := d.IndexDocument(context.Background(), doc); err != nil {
			log.Printf("vector index doc %d: %v", doc.ID, err)
		}
	}()
}

func (d *DocumentIndexer) IndexDocument(ctx context.Context, doc *models.AgentDocument) error {
	if doc == nil || doc.StorageID == nil {
		return fmt.Errorf("invalid document")
	}
	if doc.Content == "" {
		d.DB.Model(doc).Updates(map[string]interface{}{"vector_status": "skipped", "chunk_count": 0})
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	d.DB.Where("document_id = ?", doc.ID).Delete(&models.DocumentChunk{})
	if d.Store != nil && d.Store.Ready() {
		_ = d.Store.DeleteByDocument(ctx, doc.ID)
	}

	parts := ChunkText(doc.Content, d.Cfg.ChunkSize, d.Cfg.ChunkOverlap)
	if len(parts) == 0 {
		d.DB.Model(doc).Updates(map[string]interface{}{"vector_status": "skipped", "chunk_count": 0})
		return nil
	}

	var vectors [][]float32
	var err error
	if d.Embedder != nil && d.Embedder.Ready() {
		texts := make([]string, len(parts))
		for i, p := range parts {
			texts[i] = p.Content
		}
		vectors, err = d.Embedder.Embed(ctx, texts)
		if err != nil {
			d.lastErr = err.Error()
			d.DB.Model(doc).Updates(map[string]interface{}{"vector_status": "failed", "error_msg": err.Error()})
			return err
		}
	}

	storageID := *doc.StorageID
	rows := make([]models.DocumentChunk, 0, len(parts))
	indexed := make([]IndexedChunk, 0, len(parts))
	for i, p := range parts {
		row := models.DocumentChunk{
			DocumentID: doc.ID,
			StorageID:  storageID,
			Path:       doc.Path,
			ChunkIndex: p.Index,
			Content:    p.Content,
			CharStart:  p.CharStart,
			CharEnd:    p.CharEnd,
		}
		if i < len(vectors) {
			indexed = append(indexed, IndexedChunk{Index: p.Index, Content: p.Content, Vector: vectors[i]})
		}
		rows = append(rows, row)
	}
	if err := d.DB.Create(&rows).Error; err != nil {
		d.lastErr = err.Error()
		return err
	}

	if d.Enabled() && d.Store != nil && d.Store.Ready() && len(indexed) > 0 {
		if err := d.Store.EnsureCollection(ctx); err != nil {
			d.lastErr = err.Error()
			d.DB.Model(doc).Updates(map[string]interface{}{"vector_status": "failed", "error_msg": err.Error()})
			return err
		}
		if err := d.Store.Upsert(ctx, doc.ID, storageID, doc.Path, indexed); err != nil {
			d.lastErr = err.Error()
			d.DB.Model(doc).Updates(map[string]interface{}{"vector_status": "failed", "error_msg": err.Error()})
			return err
		}
	}

	status := "ready"
	if !d.Enabled() {
		status = "skipped"
	}
	d.DB.Model(doc).Updates(map[string]interface{}{
		"vector_status": status,
		"chunk_count":   len(rows),
		"error_msg":     "",
	})
	d.lastErr = ""
	return nil
}

func (d *DocumentIndexer) DeleteDocument(ctx context.Context, documentID uint) error {
	d.DB.Where("document_id = ?", documentID).Delete(&models.DocumentChunk{})
	if d.Store != nil && d.Store.Ready() {
		return d.Store.DeleteByDocument(ctx, documentID)
	}
	return nil
}

func (d *DocumentIndexer) DeleteStoragePath(ctx context.Context, storageID uint, pathPrefix string) error {
	pathPrefix = strings.TrimSpace(pathPrefix)
	var docIDs []uint
	d.DB.Model(&models.AgentDocument{}).
		Where("storage_id = ? AND (path = ? OR path LIKE ?)", storageID, pathPrefix, pathPrefix+"/%").
		Pluck("id", &docIDs)
	d.DB.Where("storage_id = ? AND (path = ? OR path LIKE ?)", storageID, pathPrefix, pathPrefix+"/%").
		Delete(&models.DocumentChunk{})
	if d.Store != nil && d.Store.Ready() {
		return d.Store.DeleteByStoragePath(ctx, storageID, pathPrefix)
	}
	return nil
}

func (d *DocumentIndexer) RenameStoragePath(ctx context.Context, storageID uint, oldPath, newPath string) error {
	d.DB.Model(&models.DocumentChunk{}).
		Where("storage_id = ? AND (path = ? OR path LIKE ?)", storageID, oldPath, oldPath+"/%").
		Update("path", gorm.Expr("REPLACE(path, ?, ?)", oldPath, newPath))
	if d.Store != nil && d.Store.Ready() {
		// Milvus path is denormalized; reindex affected docs on next access or delete+reindex
		_ = d.DeleteStoragePath(ctx, storageID, oldPath)
	}
	return nil
}

func (d *DocumentIndexer) SearchInScope(ctx context.Context, storageID uint, dirPath string, query string, topK int) ([]models.DocumentChunk, error) {
	query = strings.TrimSpace(query)
	if query == "" || !d.Enabled() || d.Embedder == nil || d.Store == nil {
		return nil, nil
	}
	vec, err := d.Embedder.EmbedOne(ctx, query)
	if err != nil {
		return nil, err
	}
	if topK <= 0 {
		topK = d.Cfg.VectorTopK
	}
	hits, err := d.Store.Search(ctx, storageID, dirPath, vec, topK)
	if err != nil {
		return nil, err
	}
	out := make([]models.DocumentChunk, 0, len(hits))
	seen := map[string]bool{}
	for _, hit := range hits {
		key := fmt.Sprintf("%d:%d", hit.DocumentID, hit.Chunk.ChunkIndex)
		if seen[key] {
			continue
		}
		seen[key] = true
		var chunk models.DocumentChunk
		err := d.DB.Where("document_id = ? AND chunk_index = ?", hit.DocumentID, hit.Chunk.ChunkIndex).
			First(&chunk).Error
		if err != nil {
			continue
		}
		out = append(out, chunk)
	}
	return out, nil
}
