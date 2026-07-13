package storage

import "testing"

func TestNormalizeS3Config(t *testing.T) {
	tests := []struct {
		name     string
		cfg      S3Config
		endpoint string
		bucket   string
		prefix   string
		ssl      bool
	}{
		{
			name: "aliyun https with path bucket",
			cfg: S3Config{
				Endpoint: "https://oss-cn-hangzhou.aliyuncs.com/my-bucket/data",
				Bucket:   "",
				UseSSL:   false,
			},
			endpoint: "oss-cn-hangzhou.aliyuncs.com",
			bucket:   "my-bucket",
			prefix:   "data",
			ssl:      true,
		},
		{
			name: "aliyun virtual host",
			cfg: S3Config{
				Endpoint: "https://my-bucket.oss-cn-hangzhou.aliyuncs.com",
				Bucket:   "",
				UseSSL:   true,
			},
			endpoint: "oss-cn-hangzhou.aliyuncs.com",
			bucket:   "my-bucket",
			ssl:      true,
		},
		{
			name: "plain host",
			cfg: S3Config{
				Endpoint: "oss-cn-beijing.aliyuncs.com",
				Bucket:   "files",
				UseSSL:   true,
			},
			endpoint: "oss-cn-beijing.aliyuncs.com",
			bucket:   "files",
			ssl:      true,
		},
		{
			name: "host with trailing path goes to prefix",
			cfg: S3Config{
				Endpoint: "s3.amazonaws.com/backup",
				Bucket:   "my-bucket",
				Prefix:   "docs",
				UseSSL:   true,
			},
			endpoint: "s3.amazonaws.com",
			bucket:   "my-bucket",
			prefix:   "docs",
			ssl:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoint, bucket, prefix, ssl, err := normalizeS3Config(tt.cfg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if endpoint != tt.endpoint {
				t.Fatalf("endpoint = %q, want %q", endpoint, tt.endpoint)
			}
			if bucket != tt.bucket {
				t.Fatalf("bucket = %q, want %q", bucket, tt.bucket)
			}
			if prefix != tt.prefix {
				t.Fatalf("prefix = %q, want %q", prefix, tt.prefix)
			}
			if ssl != tt.ssl {
				t.Fatalf("ssl = %v, want %v", ssl, tt.ssl)
			}
		})
	}
}
