package storage

// CloudAccountInfo 云盘账号与容量信息。
type CloudAccountInfo struct {
	Provider     string `json:"provider"`
	AccountName  string `json:"account_name"`
	AvatarURL    string `json:"avatar_url,omitempty"`
	VipType      int    `json:"vip_type,omitempty"`
	TotalBytes   int64  `json:"total_bytes"`
	UsedBytes    int64  `json:"used_bytes"`
	FreeBytes    int64  `json:"free_bytes,omitempty"`
	OAuthScope   string `json:"oauth_scope,omitempty"`
	ShareCapable bool   `json:"share_capable"`
}

// CloudAccountDriver 支持查询云盘账号与容量信息的驱动。
type CloudAccountDriver interface {
	CloudAccountInfo() (CloudAccountInfo, error)
}

func AsCloudAccountDriver(d Driver) (CloudAccountDriver, bool) {
	ca, ok := d.(CloudAccountDriver)
	return ca, ok
}
