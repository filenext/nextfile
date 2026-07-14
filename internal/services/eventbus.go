package services

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

type FileEvent struct {
	Type      string                 `json:"event_type"`
	Timestamp string                 `json:"timestamp"`
	User      map[string]interface{} `json:"user,omitempty"`
	File      map[string]interface{} `json:"file,omitempty"`
}

type EventBus struct {
	DB     *gorm.DB
	Docs   *AgentDocumentService
	AIDir  *AIDirectoryService
	mu     sync.Mutex
	client *http.Client
}

func NewEventBus(db *gorm.DB) *EventBus {
	return &EventBus{
		DB:     db,
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (b *EventBus) SetDocumentService(docs *AgentDocumentService) {
	b.Docs = docs
}

func (b *EventBus) SetAIDirectoryService(ai *AIDirectoryService) {
	b.AIDir = ai
}

func (b *EventBus) Emit(eventType string, user *models.User, file map[string]interface{}) {
	evt := FileEvent{
		Type:      eventType,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		File:      file,
	}
	if user != nil {
		evt.User = map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
		}
	}
	raw, _ := json.Marshal(evt)
	log.Printf("eventbus: %s", string(raw))

	if b.Docs != nil && user != nil && file != nil {
		sid := fileStorageID(file)
		path, _ := file["path"].(string)
		if sid > 0 && path != "" {
			switch eventType {
			case "file.upload":
				b.Docs.OnFileUpload(user, sid, path, "", b.AIDir)
			case "file.delete":
				b.Docs.OnFileDelete(sid, path, b.AIDir)
			case "file.rename", "file.move":
				oldPath, _ := file["old_path"].(string)
				newPath, _ := file["new_path"].(string)
				if oldPath != "" && newPath != "" {
					b.Docs.OnFileRename(sid, oldPath, newPath, b.AIDir)
					if eventType == "file.move" {
						b.Docs.OnFileUpload(user, sid, newPath, "", b.AIDir)
					}
				}
			}
		}
	}

	var plugins []models.Plugin
	b.DB.Where("enabled = ?", 1).Find(&plugins)
	for _, pl := range plugins {
		hooks := parseHooks(pl.Hooks)
		if !hooks[eventType] {
			continue
		}
		url := pl.WebhookURL
		if url == "" {
			continue
		}
		go b.postWebhook(url, raw)
	}
}

func parseHooks(raw string) map[string]bool {
	out := map[string]bool{}
	if raw == "" {
		return out
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return out
	}
	for _, h := range list {
		out[h] = true
	}
	return out
}

func (b *EventBus) postWebhook(url string, body []byte) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := b.client.Do(req)
	if err != nil {
		log.Printf("eventbus webhook %s: %v", url, err)
		return
	}
	res.Body.Close()
}

func fileStorageID(file map[string]interface{}) uint {
	if sid, ok := file["storage_id"].(uint); ok {
		return sid
	}
	if sidF, ok := file["storage_id"].(float64); ok {
		return uint(sidF)
	}
	return 0
}
