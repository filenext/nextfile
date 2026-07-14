package settings

type GatewayProtocol struct {
	Enabled     bool   `json:"enabled"`
	Port        int    `json:"port"`
	Listen      string `json:"listen"` // 空 = 0.0.0.0
	PasvMinPort int    `json:"pasv_min_port,omitempty"` // FTP 被动模式端口下限（含）
	PasvMaxPort int    `json:"pasv_max_port,omitempty"` // FTP 被动模式端口上限（含）
}

type GatewaySMB struct {
	Enabled      bool   `json:"enabled"`
	Port         int    `json:"port"`
	Listen       string `json:"listen"`
	ShareName    string `json:"share_name"`
	PublicHost   string `json:"public_host"`
	Discoverable bool   `json:"discoverable"` // 预留；进程内实现暂不发 wsdd
}

type GatewayNFS struct {
	Enabled    bool   `json:"enabled"`
	Port       int    `json:"port"`
	Listen     string `json:"listen"`
	ExportPath string `json:"export_path"` // 空=默认本地存储根
	PublicHost string `json:"public_host"`
}

type Gateway struct {
	Enabled               bool            `json:"enabled"`
	PersonalTokensEnabled bool            `json:"personal_tokens_enabled"`
	PublicHost            string          `json:"public_host"`
	DefaultStorageID      uint            `json:"default_storage_id"`
	WebDAV                GatewayProtocol `json:"webdav"`
	FTP                   GatewayProtocol `json:"ftp"`
	SFTP                  GatewayProtocol `json:"sftp"`
	S3                    GatewayProtocol `json:"s3"`
	SMB                   GatewaySMB      `json:"smb"`
	NFS                   GatewayNFS      `json:"nfs"`
}

func DefaultGateway() Gateway {
	return Gateway{
		Enabled:               false,
		PersonalTokensEnabled: true,
		PublicHost:            "",
		DefaultStorageID:      0,
		WebDAV:                GatewayProtocol{Enabled: false, Port: 8082, Listen: "0.0.0.0"},
		FTP:                   GatewayProtocol{Enabled: false, Port: 2121, Listen: "0.0.0.0", PasvMinPort: 2122, PasvMaxPort: 2131},
		SFTP:                  GatewayProtocol{Enabled: false, Port: 2222, Listen: "0.0.0.0"},
		S3:                    GatewayProtocol{Enabled: false, Port: 9000, Listen: "0.0.0.0"},
		SMB: GatewaySMB{
			Enabled:      false,
			Port:         445,
			Listen:       "0.0.0.0",
			ShareName:    "nextfile",
			Discoverable: false,
		},
		NFS: GatewayNFS{
			Enabled:    false,
			Port:       2049,
			Listen:     "0.0.0.0",
			ExportPath: "",
		},
	}
}

// MergeGatewayDefaults 补齐旧配置缺失的 FTP PASV 端口范围等字段。
func MergeGatewayDefaults(cfg Gateway) Gateway {
	def := DefaultGateway()
	if cfg.FTP.Port <= 0 {
		cfg.FTP.Port = def.FTP.Port
	}
	if cfg.FTP.PasvMinPort <= 0 {
		cfg.FTP.PasvMinPort = def.FTP.PasvMinPort
	}
	if cfg.FTP.PasvMaxPort <= 0 {
		cfg.FTP.PasvMaxPort = def.FTP.PasvMaxPort
	}
	if cfg.FTP.PasvMaxPort < cfg.FTP.PasvMinPort {
		cfg.FTP.PasvMaxPort = cfg.FTP.PasvMinPort
	}
	return cfg
}
