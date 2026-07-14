package handlers

import (
	"context"
	"time"

	"github.com/filenext/nextfile/internal/config"
	"github.com/filenext/nextfile/internal/response"
	"github.com/filenext/nextfile/internal/vector"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type HealthHandler struct {
	DB      *gorm.DB
	Cfg     *config.Config
	Indexer *vector.DocumentIndexer
}

func (h *HealthHandler) Check(c *gin.Context) {
	out := map[string]interface{}{
		"status": "ok",
	}
	if h.DB != nil {
		sqlDB, err := h.DB.DB()
		if err != nil {
			out["database"] = "error"
			out["status"] = "degraded"
		} else if err := sqlDB.Ping(); err != nil {
			out["database"] = "error"
			out["status"] = "degraded"
		} else {
			out["database"] = "ok"
		}
	}
	if h.Cfg != nil {
		out["vector_enabled"] = h.Cfg.VectorEnabled()
	}
	if h.Indexer != nil {
		for k, v := range h.Indexer.Status() {
			out[k] = v
		}
		if h.Cfg != nil && h.Cfg.MilvusEnabled {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := h.Indexer.PingMilvus(ctx); err != nil {
				out["milvus"] = "error"
				out["status"] = "degraded"
			} else {
				out["milvus"] = "ok"
			}
		}
	}
	response.OK(c, out, "ok")
}
