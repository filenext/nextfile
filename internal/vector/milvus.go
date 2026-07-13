package vector

import (
	"context"
	"fmt"
	"strings"

	"github.com/milvus-io/milvus-sdk-go/v2/client"
	"github.com/milvus-io/milvus-sdk-go/v2/entity"
)

type MilvusStore struct {
	Addr       string
	Collection string
	Dim        int
	cli        client.Client
}

func NewMilvusStore(addr, collection string, dim int) *MilvusStore {
	return &MilvusStore{
		Addr:       addr,
		Collection: collection,
		Dim:        dim,
	}
}

func (m *MilvusStore) connect(ctx context.Context) (client.Client, error) {
	if m.cli != nil {
		return m.cli, nil
	}
	cli, err := client.NewGrpcClient(ctx, m.Addr)
	if err != nil {
		return nil, err
	}
	m.cli = cli
	return cli, nil
}

func (m *MilvusStore) Ready() bool {
	return m != nil && m.Addr != ""
}

func (m *MilvusStore) EnsureCollection(ctx context.Context) error {
	cli, err := m.connect(ctx)
	if err != nil {
		return err
	}
	has, err := cli.HasCollection(ctx, m.Collection)
	if err != nil {
		return err
	}
	if has {
		return cli.LoadCollection(ctx, m.Collection, false)
	}
	schema := &entity.Schema{
		CollectionName: m.Collection,
		Description:    "document chunks",
		AutoID:         true,
		Fields: []*entity.Field{
			{Name: "id", DataType: entity.FieldTypeInt64, PrimaryKey: true, AutoID: true},
			{Name: "document_id", DataType: entity.FieldTypeInt64},
			{Name: "storage_id", DataType: entity.FieldTypeInt64},
			{Name: "path", DataType: entity.FieldTypeVarChar, TypeParams: map[string]string{"max_length": "512"}},
			{Name: "chunk_index", DataType: entity.FieldTypeInt64},
			{Name: "vector", DataType: entity.FieldTypeFloatVector, TypeParams: map[string]string{"dim": fmt.Sprintf("%d", m.Dim)}},
		},
	}
	if err := cli.CreateCollection(ctx, schema, 1); err != nil {
		return err
	}
	idx, err := entity.NewIndexHNSW(entity.L2, 16, 64)
	if err != nil {
		return err
	}
	if err := cli.CreateIndex(ctx, m.Collection, "vector", idx, false); err != nil {
		return err
	}
	return cli.LoadCollection(ctx, m.Collection, false)
}

func (m *MilvusStore) Upsert(ctx context.Context, documentID, storageID uint, path string, chunks []IndexedChunk) error {
	if len(chunks) == 0 {
		return nil
	}
	cli, err := m.connect(ctx)
	if err != nil {
		return err
	}
	if err := m.EnsureCollection(ctx); err != nil {
		return err
	}
	docIDs := make([]int64, len(chunks))
	storageIDs := make([]int64, len(chunks))
	paths := make([]string, len(chunks))
	indices := make([]int64, len(chunks))
	vectors := make([][]float32, len(chunks))
	for i, c := range chunks {
		docIDs[i] = int64(documentID)
		storageIDs[i] = int64(storageID)
		paths[i] = path
		indices[i] = int64(c.Index)
		vectors[i] = c.Vector
	}
	_, err = cli.Insert(ctx, m.Collection, "",
		entity.NewColumnInt64("document_id", docIDs),
		entity.NewColumnInt64("storage_id", storageIDs),
		entity.NewColumnVarChar("path", paths),
		entity.NewColumnInt64("chunk_index", indices),
		entity.NewColumnFloatVector("vector", m.Dim, vectors),
	)
	return err
}

func (m *MilvusStore) DeleteByDocument(ctx context.Context, documentID uint) error {
	cli, err := m.connect(ctx)
	if err != nil {
		return err
	}
	expr := fmt.Sprintf("document_id == %d", documentID)
	return cli.Delete(ctx, m.Collection, "", expr)
}

func (m *MilvusStore) DeleteByStoragePath(ctx context.Context, storageID uint, pathPrefix string) error {
	cli, err := m.connect(ctx)
	if err != nil {
		return err
	}
	pathPrefix = strings.TrimRight(pathPrefix, "/")
	expr := fmt.Sprintf(`storage_id == %d && (path == "%s" || path like "%s/%%")`, storageID, escapeExpr(pathPrefix), escapeExpr(pathPrefix))
	return cli.Delete(ctx, m.Collection, "", expr)
}

func (m *MilvusStore) Search(ctx context.Context, storageID uint, dirPath string, queryVec []float32, topK int) ([]ChunkHit, error) {
	cli, err := m.connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.EnsureCollection(ctx); err != nil {
		return nil, err
	}
	dirPath = normalizeDir(dirPath)
	filter := fmt.Sprintf("storage_id == %d", storageID)
	if dirPath != "/" {
		filter = fmt.Sprintf(`storage_id == %d && (path == "%s" || path like "%s/%%")`, storageID, escapeExpr(dirPath), escapeExpr(dirPath))
	}
	sp, _ := entity.NewIndexHNSWSearchParam(32)
	results, err := cli.Search(ctx, m.Collection, []string{}, filter,
		[]string{"document_id", "storage_id", "path", "chunk_index"},
		[]entity.Vector{entity.FloatVector(queryVec)},
		"vector", entity.L2, topK, sp)
	if err != nil {
		return nil, err
	}
	out := make([]ChunkHit, 0, topK)
	for _, r := range results {
		docCol := r.Fields.GetColumn("document_id")
		storageCol := r.Fields.GetColumn("storage_id")
		pathCol := r.Fields.GetColumn("path")
		idxCol := r.Fields.GetColumn("chunk_index")
		for i := 0; i < r.ResultCount; i++ {
			hit := ChunkHit{Score: r.Scores[i]}
			if docCol != nil {
				if v, err := docCol.GetAsInt64(i); err == nil {
					hit.DocumentID = uint(v)
				}
			}
			if storageCol != nil {
				if v, err := storageCol.GetAsInt64(i); err == nil {
					hit.StorageID = uint(v)
				}
			}
			if pathCol != nil {
				if v, err := pathCol.GetAsString(i); err == nil {
					hit.Path = v
				}
			}
			if idxCol != nil {
				if v, err := idxCol.GetAsInt64(i); err == nil {
					hit.Chunk.ChunkIndex = int(v)
					hit.Chunk.DocumentID = hit.DocumentID
					hit.Chunk.StorageID = hit.StorageID
					hit.Chunk.Path = hit.Path
				}
			}
			out = append(out, hit)
		}
	}
	return out, nil
}

func escapeExpr(s string) string {
	return strings.ReplaceAll(s, `"`, `\"`)
}

func normalizeDir(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}
