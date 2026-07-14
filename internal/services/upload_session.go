package services

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	DefaultChunkSize int64 = 4 << 20 // 4 MiB
	MinChunkSize     int64 = 1 << 20 // 1 MiB
	MaxChunkSize     int64 = 16 << 20
)

type UploadSessionService struct {
	DB  *gorm.DB
	Cfg *config.Config
}

func (s *UploadSessionService) tempRoot() string {
	root := s.Cfg.UploadTempRoot
	if root == "" {
		root = "./data/uploads"
	}
	return root
}

func (s *UploadSessionService) sessionDir(id string) string {
	return filepath.Join(s.tempRoot(), id)
}

func (s *UploadSessionService) chunkPath(id string, index int) string {
	return filepath.Join(s.sessionDir(id), strconv.Itoa(index))
}

func (s *UploadSessionService) ttl() time.Duration {
	h := s.Cfg.UploadSessionTTLHours
	if h <= 0 {
		h = 48
	}
	return time.Duration(h) * time.Hour
}

func ClampChunkSize(n int64) int64 {
	if n <= 0 {
		return DefaultChunkSize
	}
	if n < MinChunkSize {
		return MinChunkSize
	}
	if n > MaxChunkSize {
		return MaxChunkSize
	}
	return n
}

func TotalChunks(fileSize, chunkSize int64) int {
	if fileSize <= 0 {
		return 1
	}
	n := int((fileSize + chunkSize - 1) / chunkSize)
	if n < 1 {
		return 1
	}
	return n
}

func ExpectedChunkSize(fileSize, chunkSize int64, index, total int) int64 {
	if index < 0 || index >= total {
		return -1
	}
	if index == total-1 {
		rem := fileSize - int64(index)*chunkSize
		if rem < 0 {
			return 0
		}
		return rem
	}
	return chunkSize
}

func (s *UploadSessionService) ListUploaded(id string, total int) ([]int, error) {
	out := make([]int, 0, total)
	for i := 0; i < total; i++ {
		info, err := os.Stat(s.chunkPath(id, i))
		if err == nil && info.Size() > 0 {
			out = append(out, i)
		}
	}
	return out, nil
}

func (s *UploadSessionService) FindActive(userID uint, fingerprint string) (*models.UploadSession, error) {
	var sess models.UploadSession
	err := s.DB.Where(
		"user_id = ? AND fingerprint = ? AND status = ? AND expires_at > ?",
		userID, fingerprint, "active", time.Now(),
	).Order("created_at DESC").First(&sess).Error
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

type InitParams struct {
	UserID      uint
	StorageID   uint
	TargetPath  string
	FileName    string
	FileSize    int64
	ChunkSize   int64
	Fingerprint string
}

func (s *UploadSessionService) Init(p InitParams) (*models.UploadSession, []int, error) {
	if p.FileSize < 0 {
		return nil, nil, fmt.Errorf("invalid file size")
	}
	if p.Fingerprint == "" {
		return nil, nil, fmt.Errorf("missing fingerprint")
	}
	chunkSize := ClampChunkSize(p.ChunkSize)
	total := TotalChunks(p.FileSize, chunkSize)

	if existing, err := s.FindActive(p.UserID, p.Fingerprint); err == nil {
		if existing.FileSize == p.FileSize &&
			existing.StorageID == p.StorageID &&
			existing.TargetPath == p.TargetPath &&
			existing.ChunkSize == chunkSize {
			existing.ExpiresAt = time.Now().Add(s.ttl())
			_ = s.DB.Model(existing).Update("expires_at", existing.ExpiresAt).Error
			uploaded, _ := s.ListUploaded(existing.ID, existing.TotalChunks)
			return existing, uploaded, nil
		}
		// fingerprint reuse with different params — abort old
		_ = s.Abort(existing.ID, p.UserID)
	}

	id := uuid.NewString()
	if err := os.MkdirAll(s.sessionDir(id), 0o755); err != nil {
		return nil, nil, err
	}
	sess := &models.UploadSession{
		ID:          id,
		UserID:      p.UserID,
		StorageID:   p.StorageID,
		TargetPath:  p.TargetPath,
		FileName:    p.FileName,
		FileSize:    p.FileSize,
		ChunkSize:   chunkSize,
		TotalChunks: total,
		Fingerprint: p.Fingerprint,
		Status:      "active",
		ExpiresAt:   time.Now().Add(s.ttl()),
	}
	if err := s.DB.Create(sess).Error; err != nil {
		_ = os.RemoveAll(s.sessionDir(id))
		return nil, nil, err
	}
	return sess, []int{}, nil
}

func (s *UploadSessionService) GetOwned(id string, userID uint) (*models.UploadSession, error) {
	var sess models.UploadSession
	err := s.DB.Where("id = ? AND user_id = ?", id, userID).First(&sess).Error
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *UploadSessionService) SaveChunk(sess *models.UploadSession, index int, r io.Reader, n int64) error {
	if sess.Status != "active" {
		return fmt.Errorf("session not active")
	}
	if time.Now().After(sess.ExpiresAt) {
		return fmt.Errorf("session expired")
	}
	want := ExpectedChunkSize(sess.FileSize, sess.ChunkSize, index, sess.TotalChunks)
	if want < 0 {
		return fmt.Errorf("invalid chunk index")
	}
	if n != want {
		return fmt.Errorf("chunk size mismatch: got %d want %d", n, want)
	}
	if err := os.MkdirAll(s.sessionDir(sess.ID), 0o755); err != nil {
		return err
	}
	tmp := s.chunkPath(sess.ID, index) + ".tmp"
	final := s.chunkPath(sess.ID, index)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	written, err := io.Copy(f, io.LimitReader(r, n))
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if written != n {
		_ = os.Remove(tmp)
		return fmt.Errorf("incomplete chunk write")
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	sess.ExpiresAt = time.Now().Add(s.ttl())
	_ = s.DB.Model(sess).Update("expires_at", sess.ExpiresAt).Error
	return nil
}

func (s *UploadSessionService) OpenMerged(sess *models.UploadSession) (io.ReadCloser, error) {
	readers := make([]io.Reader, 0, sess.TotalChunks)
	files := make([]*os.File, 0, sess.TotalChunks)
	cleanup := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	for i := 0; i < sess.TotalChunks; i++ {
		want := ExpectedChunkSize(sess.FileSize, sess.ChunkSize, i, sess.TotalChunks)
		info, err := os.Stat(s.chunkPath(sess.ID, i))
		if err != nil || info.Size() != want {
			cleanup()
			return nil, fmt.Errorf("missing chunk %d", i)
		}
		f, err := os.Open(s.chunkPath(sess.ID, i))
		if err != nil {
			cleanup()
			return nil, err
		}
		files = append(files, f)
		readers = append(readers, f)
	}
	return &mergedReader{
		Reader: io.MultiReader(readers...),
		close:  cleanup,
	}, nil
}

type mergedReader struct {
	io.Reader
	close func()
}

func (m *mergedReader) Close() error {
	if m.close != nil {
		m.close()
	}
	return nil
}

func (s *UploadSessionService) MarkCompleted(id string) error {
	return s.DB.Model(&models.UploadSession{}).Where("id = ?", id).Updates(map[string]interface{}{
		"status": "completed",
	}).Error
}

func (s *UploadSessionService) Abort(id string, userID uint) error {
	sess, err := s.GetOwned(id, userID)
	if err != nil {
		return err
	}
	_ = s.DB.Model(sess).Update("status", "aborted").Error
	_ = os.RemoveAll(s.sessionDir(id))
	return nil
}

func (s *UploadSessionService) CleanupCompleted(id string) {
	_ = os.RemoveAll(s.sessionDir(id))
}

func (s *UploadSessionService) CleanupExpired() {
	var expired []models.UploadSession
	s.DB.Where("expires_at < ? OR status IN ?", time.Now(), []string{"completed", "aborted"}).
		Limit(200).Find(&expired)
	for _, sess := range expired {
		_ = os.RemoveAll(s.sessionDir(sess.ID))
		if sess.Status == "active" {
			_ = s.DB.Model(&sess).Update("status", "aborted").Error
		} else if sess.Status == "completed" || sess.Status == "aborted" {
			// drop old rows older than TTL past expires
			if time.Since(sess.ExpiresAt) > 24*time.Hour {
				_ = s.DB.Delete(&sess).Error
			}
		}
	}
	// orphan dirs
	entries, err := os.ReadDir(s.tempRoot())
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var count int64
		s.DB.Model(&models.UploadSession{}).Where("id = ? AND status = ?", e.Name(), "active").Count(&count)
		if count == 0 {
			_ = os.RemoveAll(filepath.Join(s.tempRoot(), e.Name()))
		}
	}
}

func StartUploadSessionCleaner(svc *UploadSessionService) {
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		svc.CleanupExpired()
		for range ticker.C {
			svc.CleanupExpired()
		}
	}()
}
