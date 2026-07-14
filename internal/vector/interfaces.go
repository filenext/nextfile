package vector

import (
	"context"

	"github.com/filenext/nextfile/internal/models"
)

type ChunkHit struct {
	Chunk      models.DocumentChunk
	DocumentID uint
	StorageID  uint
	Path       string
	Score      float32
}

type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
	EmbedOne(ctx context.Context, text string) ([]float32, error)
	Ready() bool
}

type VectorStore interface {
	Ready() bool
	EnsureCollection(ctx context.Context) error
	Upsert(ctx context.Context, documentID, storageID uint, path string, chunks []IndexedChunk) error
	DeleteByDocument(ctx context.Context, documentID uint) error
	DeleteByStoragePath(ctx context.Context, storageID uint, pathPrefix string) error
	Search(ctx context.Context, storageID uint, dirPath string, queryVec []float32, topK int) ([]ChunkHit, error)
}

type IndexedChunk struct {
	Index   int
	Content string
	Vector  []float32
	MilvusID int64
}

type Indexer interface {
	IndexDocument(ctx context.Context, doc *models.AgentDocument) error
	DeleteDocument(ctx context.Context, documentID uint) error
	DeleteStoragePath(ctx context.Context, storageID uint, pathPrefix string) error
	RenameStoragePath(ctx context.Context, storageID uint, oldPath, newPath string) error
	SearchInScope(ctx context.Context, storageID uint, dirPath string, query string, topK int) ([]models.DocumentChunk, error)
	Enabled() bool
	Status() map[string]interface{}
}
