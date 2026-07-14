package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/storage"
	"gorm.io/gorm"
)

type StorageSyncEngine struct {
	DB      *gorm.DB
	Manager *storage.Manager
	mu      sync.Mutex
	active  map[uint]bool
}

type SyncStats struct {
	Uploaded int `json:"uploaded"`
	Skipped  int `json:"skipped"`
	Deleted  int `json:"deleted"`
	Failed   int `json:"failed"`
}

func NewStorageSyncEngine(db *gorm.DB, mgr *storage.Manager) *StorageSyncEngine {
	return &StorageSyncEngine{
		DB:      db,
		Manager: mgr,
		active:  make(map[uint]bool),
	}
}

func (e *StorageSyncEngine) RunTask(taskID uint, trigger string) error {
	e.mu.Lock()
	if e.active[taskID] {
		e.mu.Unlock()
		return fmt.Errorf("同步任务正在执行中")
	}
	e.active[taskID] = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.active, taskID)
		e.mu.Unlock()
	}()

	var task models.StorageSync
	if err := e.DB.First(&task, taskID).Error; err != nil {
		LogSystem(e.DB, "sync", "fail", "storage_sync.run.failed", fmt.Sprintf("任务 #%d 不存在", taskID))
		return fmt.Errorf("同步任务不存在")
	}
	if !task.IsEnabled() {
		LogSystem(e.DB, "sync", "fail", "storage_sync.run.failed", fmt.Sprintf("任务「%s」已禁用", task.Name))
		return fmt.Errorf("同步任务已禁用")
	}
	if task.Running != 0 {
		return fmt.Errorf("同步任务正在执行中")
	}

	triggerLabel := "手动"
	if trigger == "scheduled" {
		triggerLabel = "定时"
	}
	LogSystem(e.DB, "sync", "ok", "storage_sync.run.start",
		fmt.Sprintf("任务「%s」%s执行开始（%s → %s）", task.Name, triggerLabel, task.SourcePath, task.DestPath))

	if err := e.DB.Model(&task).Update("running", 1).Error; err != nil {
		return err
	}
	defer e.DB.Model(&task).Update("running", 0)

	stats, err := e.execute(&task)
	now := time.Now().UTC()
	task.LastRunAt = &now
	if err != nil {
		task.LastStatus = "failed"
		task.LastError = err.Error()
		LogSystem(e.DB, "sync", "fail", "storage_sync.run.failed",
			fmt.Sprintf("任务「%s」%s执行失败：%s | 上传%d 跳过%d 删除%d 失败%d",
				task.Name, triggerLabel, err.Error(), stats.Uploaded, stats.Skipped, stats.Deleted, stats.Failed))
	} else {
		task.LastStatus = "success"
		task.LastError = ""
		LogSystem(e.DB, "sync", "ok", "storage_sync.run.success",
			fmt.Sprintf("任务「%s」%s执行成功 | 上传%d 跳过%d 删除%d 失败%d",
				task.Name, triggerLabel, stats.Uploaded, stats.Skipped, stats.Deleted, stats.Failed))
	}
	if raw, encErr := json.Marshal(stats); encErr == nil {
		task.LastStats = string(raw)
	}
	_ = e.DB.Save(&task).Error
	return err
}

func (e *StorageSyncEngine) execute(task *models.StorageSync) (SyncStats, error) {
	stats := SyncStats{}
	srcStorage, err := e.Manager.GetStorage(task.SourceStorageID)
	if err != nil {
		return stats, err
	}
	dstStorage, err := e.Manager.GetStorage(task.DestStorageID)
	if err != nil {
		return stats, err
	}
	if !srcStorage.IsEnabled() || !dstStorage.IsEnabled() {
		return stats, fmt.Errorf("源或目标存储源未启用")
	}
	srcDrv, err := e.Manager.DriverFor(srcStorage)
	if err != nil {
		return stats, fmt.Errorf("源存储驱动不可用: %w", err)
	}
	dstDrv, err := e.Manager.DriverFor(dstStorage)
	if err != nil {
		return stats, fmt.Errorf("目标存储驱动不可用: %w", err)
	}

	sourceRoot := storage.NormalizeVirtual(task.SourcePath)
	destRoot := storage.NormalizeVirtual(task.DestPath)
	if err := dstDrv.MkdirAll(destRoot); err != nil && !errors.Is(err, storage.ErrExists) {
		return stats, fmt.Errorf("创建目标目录失败: %w", err)
	}

	var syncErr error
	if err := e.syncDir(srcDrv, dstDrv, sourceRoot, destRoot, task.Mode, &stats); err != nil {
		syncErr = err
	}
	if task.Mode == "mirror" {
		if err := e.pruneExtra(dstDrv, srcDrv, sourceRoot, destRoot, &stats); err != nil && syncErr == nil {
			syncErr = err
		}
	}
	if stats.Failed > 0 && syncErr == nil {
		syncErr = fmt.Errorf("部分文件同步失败（%d 个）", stats.Failed)
	}
	return stats, syncErr
}

func (e *StorageSyncEngine) syncDir(src, dst storage.Driver, sourceRoot, destRoot, mode string, stats *SyncStats) error {
	items, err := src.List(sourceRoot)
	if err != nil {
		return err
	}
	for _, item := range items {
		destPath := storage.MapSyncDestPath(sourceRoot, destRoot, item.Path)
		if item.IsDir {
			if err := dst.MkdirAll(destPath); err != nil && !errors.Is(err, storage.ErrExists) {
				stats.Failed++
				continue
			}
			if err := e.syncDir(src, dst, item.Path, destPath, mode, stats); err != nil {
				return err
			}
			continue
		}
		if e.shouldSkip(dst, destPath, item, mode) {
			stats.Skipped++
			continue
		}
		if err := e.copyFile(src, dst, item.Path, destPath); err != nil {
			stats.Failed++
			continue
		}
		stats.Uploaded++
	}
	return nil
}

func (e *StorageSyncEngine) shouldSkip(dst storage.Driver, destPath string, srcItem storage.FileItem, mode string) bool {
	if mode == "mirror" {
		return false
	}
	parent := storage.ParentVirtual(destPath)
	name := storage.BaseName(destPath)
	items, err := dst.List(parent)
	if err != nil {
		return false
	}
	for _, it := range items {
		if it.Name == name && !it.IsDir {
			return it.Size == srcItem.Size
		}
	}
	return false
}

func (e *StorageSyncEngine) copyFile(src, dst storage.Driver, srcPath, destPath string) error {
	rc, _, err := src.ReadFile(srcPath)
	if err != nil {
		return err
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	parent := storage.ParentVirtual(destPath)
	name := storage.BaseName(destPath)
	if err := dst.MkdirAll(parent); err != nil && !errors.Is(err, storage.ErrExists) {
		return err
	}
	return dst.SaveFile(parent, name, data)
}

func (e *StorageSyncEngine) pruneExtra(dst, src storage.Driver, sourceRoot, destRoot string, stats *SyncStats) error {
	dstItems, err := dst.List(destRoot)
	if err != nil {
		return err
	}
	for _, d := range dstItems {
		srcPath := storage.MapSyncDestPath(destRoot, sourceRoot, d.Path)
		if d.IsDir {
			if _, err := src.List(srcPath); errors.Is(err, storage.ErrNotFound) {
				if delErr := dst.Delete([]string{d.Path}); delErr == nil {
					stats.Deleted++
				}
				continue
			}
			if err := e.pruneExtra(dst, src, srcPath, d.Path, stats); err != nil {
				return err
			}
			continue
		}
		if _, _, err := src.ReadFile(srcPath); errors.Is(err, storage.ErrNotFound) {
			if delErr := dst.Delete([]string{d.Path}); delErr == nil {
				stats.Deleted++
			}
		}
	}
	return nil
}

func (e *StorageSyncEngine) RunDueTasks() {
	var tasks []models.StorageSync
	e.DB.Where("enabled = ? AND schedule_interval_minutes > 0 AND running = 0", 1).Find(&tasks)
	now := time.Now().UTC()
	for _, task := range tasks {
		if task.LastRunAt != nil {
			next := task.LastRunAt.Add(time.Duration(task.ScheduleIntervalMinutes) * time.Minute)
			if now.Before(next) {
				continue
			}
		}
		go func(id uint) {
			if err := e.RunTask(id, "scheduled"); err != nil {
				fmt.Printf("storage sync task %d: %v\n", id, err)
			}
		}(task.ID)
	}
}

func StartStorageSyncScheduler(engine *StorageSyncEngine) {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			engine.RunDueTasks()
		}
	}()
}
