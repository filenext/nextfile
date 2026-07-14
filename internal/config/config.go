package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Host                 string
	Port                 string
	DatabaseURL          string
	SecretKey            string
	JWTAlgorithm         string
	JWTExpireDays        int
	DefaultAdminUser     string
	DefaultAdminPassword string
	DefaultSuperAdminUser     string
	DefaultSuperAdminPassword string
	CORSOrigins          string
	PublicBaseURL        string
	LoginMaxAttempts     int
	LoginWindowSeconds   int
	LoginLockSeconds     int
	StorageLocalRoot     string
	AvatarsRoot          string
	UploadTempRoot       string
	UploadSessionTTLHours int

	// Vector / RAG
	EmbeddingBaseURL string
	EmbeddingAPIKey  string
	EmbeddingModel   string
	EmbeddingDim     int
	MilvusEnabled    bool
	MilvusAddress    string
	MilvusCollection string
	ChunkSize        int
	ChunkOverlap     int
	VectorTopK       int
}

func Load() *Config {
	return &Config{
		Host:                 getEnv("HOST", "0.0.0.0"),
		Port:                 getEnv("PORT", "8080"),
		DatabaseURL:          getEnv("DATABASE_URL", "file:ai_file.db?cache=shared&_fk=1"),
		SecretKey:            getEnv("SECRET_KEY", "change-me-in-production"),
		JWTAlgorithm:         getEnv("JWT_ALGORITHM", "HS256"),
		JWTExpireDays:        getEnvInt("JWT_EXPIRE_DAYS", 7),
		DefaultAdminUser:          getEnv("DEFAULT_ADMIN_USERNAME", "admin"),
		DefaultAdminPassword:      getEnv("DEFAULT_ADMIN_PASSWORD", "admin2026"),
		DefaultSuperAdminUser:     getEnv("DEFAULT_SUPERADMIN_USERNAME", "superadmin"),
		DefaultSuperAdminPassword: getEnv("DEFAULT_SUPERADMIN_PASSWORD", "superadmin2026"),
		CORSOrigins:               getEnv("CORS_ORIGINS", "*"),
		PublicBaseURL:        strings.TrimRight(strings.TrimSpace(getEnv("PUBLIC_BASE_URL", "")), "/"),
		LoginMaxAttempts:     getEnvInt("LOGIN_MAX_ATTEMPTS", 8),
		LoginWindowSeconds:   getEnvInt("LOGIN_WINDOW_SECONDS", 300),
		LoginLockSeconds:     getEnvInt("LOGIN_LOCK_SECONDS", 600),
		StorageLocalRoot:      getEnv("STORAGE_LOCAL_ROOT", "./data"),
		AvatarsRoot:           getEnv("AVATARS_ROOT", "./data/avatars"),
		UploadTempRoot:        getEnv("UPLOAD_TEMP_ROOT", "./data/uploads"),
		UploadSessionTTLHours: getEnvInt("UPLOAD_SESSION_TTL_HOURS", 48),

		EmbeddingBaseURL: strings.TrimRight(getEnv("EMBEDDING_BASE_URL", ""), "/"),
		EmbeddingAPIKey:  getEnv("EMBEDDING_API_KEY", ""),
		EmbeddingModel:   getEnv("EMBEDDING_MODEL", "text-embedding-3-small"),
		EmbeddingDim:     getEnvInt("EMBEDDING_DIM", 1536),
		MilvusEnabled:    getEnvBool("MILVUS_ENABLED", false),
		MilvusAddress:    getEnv("MILVUS_ADDRESS", "localhost:19530"),
		MilvusCollection: getEnv("MILVUS_COLLECTION", "document_chunks"),
		ChunkSize:        getEnvInt("CHUNK_SIZE", 800),
		ChunkOverlap:     getEnvInt("CHUNK_OVERLAP", 120),
		VectorTopK:       getEnvInt("VECTOR_TOP_K", 8),
	}
}

func (c *Config) VectorEnabled() bool {
	return c.MilvusEnabled && c.EmbeddingBaseURL != ""
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func getEnvBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return def
}
