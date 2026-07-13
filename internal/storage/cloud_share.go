package storage

// CloudShareResult 云盘原生分享结果（由存储驱动直接调用云厂商 API 创建）。
type CloudShareResult struct {
	Link     string `json:"link"`
	ShortURL string `json:"short_url,omitempty"`
	Password string `json:"password,omitempty"`
	Period   int    `json:"period_days"`
	Provider string `json:"provider"`
}

// CloudShareDriver 支持在云盘侧创建分享链接的驱动。
type CloudShareDriver interface {
	CreateCloudShare(path string, periodDays int, password string) (CloudShareResult, error)
}

func AsCloudShareDriver(d Driver) (CloudShareDriver, bool) {
	cs, ok := d.(CloudShareDriver)
	return cs, ok
}
