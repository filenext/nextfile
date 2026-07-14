package storage

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

const (
	baiduPanAPIBase    = "https://pan.baidu.com/rest/2.0/xpan/file"
	baiduPanShareBase  = "https://pan.baidu.com/rest/2.0/xpan/share"
	baiduPanNASBase    = "https://pan.baidu.com/rest/2.0/xpan/nas"
	baiduPanQuotaBase  = "https://pan.baidu.com/api/quota"
	baiduPanUploadBase = "https://d.pcs.baidu.com/rest/2.0/pcs/superfile2"
	baiduPanLocateBase = "https://d.pcs.baidu.com/rest/2.0/pcs/file"
	baiduOAuthTokenURL = "https://openapi.baidu.com/oauth/2.0/token"
	baiduPanAppID      = "250528"
	baiduPanChunkSize  = 4 * 1024 * 1024
	baiduPanUserAgent  = "pan.baidu.com"
)

type baiduPanEntry struct {
	FSID           int64  `json:"fs_id"`
	FSIDAlt        int64  `json:"fsid"`
	Path           string `json:"path"`
	ServerFilename string `json:"server_filename"`
	Size           int64  `json:"size"`
	IsDir          int    `json:"isdir"`
	ServerMTime    int64  `json:"server_mtime"`
}

func (e *baiduPanEntry) getFSID() int64 {
	if e == nil {
		return 0
	}
	if e.FSID != 0 {
		return e.FSID
	}
	return e.FSIDAlt
}

type baiduPanResponse struct {
	Errno int             `json:"errno"`
	List  []baiduPanEntry `json:"list"`
	Info  []baiduPanEntry `json:"info"`
}

type baiduPrecreateResp struct {
	Errno      int    `json:"errno"`
	UploadID   string `json:"uploadid"`
	ReturnType int    `json:"return_type"`
	BlockList  []int  `json:"block_list"`
}

type BaiduPanDriver struct {
	storageID    uint
	db           *gorm.DB
	cfg          CloudStorageConfig
	clientID     string
	clientSecret string
	basePath     string
	http         *http.Client
}

type BaiduPanOptions struct {
	StorageID    uint
	DB           *gorm.DB
	Config       CloudStorageConfig
	ClientID     string
	ClientSecret string
}

func NewBaiduPanDriver(opts BaiduPanOptions) (*BaiduPanDriver, error) {
	if strings.TrimSpace(opts.Config.AccessToken) == "" {
		return nil, fmt.Errorf("百度网盘未授权，请先在存储源中完成 OAuth 授权")
	}
	if strings.TrimSpace(opts.ClientID) == "" || strings.TrimSpace(opts.ClientSecret) == "" {
		return nil, fmt.Errorf("请先在「云盘对接」中配置百度网盘 Client ID / Secret")
	}
	basePath := NormalizeVirtual(opts.Config.RemotePath)
	if basePath == "" {
		basePath = "/"
	}
	return &BaiduPanDriver{
		storageID:    opts.StorageID,
		db:           opts.DB,
		cfg:          opts.Config,
		clientID:     opts.ClientID,
		clientSecret: opts.ClientSecret,
		basePath:     basePath,
		http:         &http.Client{Timeout: 120 * time.Second},
	}, nil
}

func baiduEncodePath(p string) string {
	return url.QueryEscape(NormalizeVirtual(p))
}

func baiduRemotePath(basePath, virtualPath string) string {
	virtualPath = NormalizeVirtual(virtualPath)
	if virtualPath == "/" {
		return basePath
	}
	if basePath == "/" {
		return virtualPath
	}
	return JoinVirtual(basePath, strings.TrimPrefix(virtualPath, "/"))
}

func baiduVirtualPath(basePath, remotePath string) string {
	remotePath = NormalizeVirtual(remotePath)
	if remotePath == basePath {
		return "/"
	}
	if basePath != "/" && strings.HasPrefix(remotePath, basePath+"/") {
		return NormalizeVirtual(strings.TrimPrefix(remotePath, basePath))
	}
	if basePath == "/" {
		return remotePath
	}
	return remotePath
}

func (d *BaiduPanDriver) remotePath(virtualPath string) string {
	return baiduRemotePath(d.basePath, virtualPath)
}

func (d *BaiduPanDriver) virtualPath(remotePath string) string {
	return baiduVirtualPath(d.basePath, remotePath)
}

func (d *BaiduPanDriver) validateUploadPath(remotePath string) error {
	remotePath = NormalizeVirtual(remotePath)
	base := NormalizeVirtual(d.basePath)
	if strings.HasPrefix(base, "/apps/") {
		if !strings.HasPrefix(remotePath, "/apps/") {
			return fmt.Errorf("百度网盘上传路径必须在 /apps/应用名/ 目录下，请在存储源配置正确的「远程根路径」")
		}
		if remotePath != base && !strings.HasPrefix(remotePath, base+"/") {
			return fmt.Errorf("上传路径必须在存储源配置的远程根路径 %s 下", base)
		}
	}
	return nil
}

func (d *BaiduPanDriver) setCommonHeaders(req *http.Request) {
	req.Header.Set("User-Agent", baiduPanUserAgent)
}

func (d *BaiduPanDriver) ensureAccessToken() error {
	if d.cfg.TokenExpiry != "" {
		if exp, err := time.Parse(time.RFC3339, d.cfg.TokenExpiry); err == nil {
			if time.Until(exp) > 5*time.Minute {
				return nil
			}
		}
	}
	if strings.TrimSpace(d.cfg.RefreshToken) == "" {
		return fmt.Errorf("百度网盘 access_token 已过期，请重新授权")
	}
	q := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {d.cfg.RefreshToken},
		"client_id":     {d.clientID},
		"client_secret": {d.clientSecret},
	}
	req, err := http.NewRequest(http.MethodGet, baiduOAuthTokenURL+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	d.setCommonHeaders(req)
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var data struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Scope        string `json:"scope"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	if json.Unmarshal(body, &data) != nil {
		return fmt.Errorf("刷新百度 token 失败")
	}
	if data.Error != "" {
		return fmt.Errorf("刷新百度 token 失败: %s", data.ErrorDesc)
	}
	if data.AccessToken == "" {
		return fmt.Errorf("刷新百度 token 失败: 空 access_token")
	}
	d.cfg.AccessToken = data.AccessToken
	if data.RefreshToken != "" {
		d.cfg.RefreshToken = data.RefreshToken
	}
	if data.ExpiresIn > 0 {
		d.cfg.TokenExpiry = time.Now().Add(time.Duration(data.ExpiresIn) * time.Second).UTC().Format(time.RFC3339)
	}
	if strings.TrimSpace(data.Scope) != "" {
		d.cfg.OAuthScope = strings.TrimSpace(data.Scope)
	}
	d.cfg.Connected = true
	return d.persistTokens()
}

func (d *BaiduPanDriver) persistTokens() error {
	var storage models.Storage
	if err := d.db.First(&storage, d.storageID).Error; err != nil {
		return err
	}
	cfg := map[string]interface{}{}
	if storage.Config != "" {
		_ = json.Unmarshal([]byte(storage.Config), &cfg)
	}
	cfg["access_token"] = d.cfg.AccessToken
	cfg["refresh_token"] = d.cfg.RefreshToken
	cfg["token_expiry"] = d.cfg.TokenExpiry
	if d.cfg.OAuthScope != "" {
		cfg["oauth_scope"] = d.cfg.OAuthScope
	}
	cfg["connected"] = true
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return d.db.Model(&storage).Update("config", string(raw)).Error
}

func (d *BaiduPanDriver) apiRequest(method, apiURL string, form url.Values) ([]byte, error) {
	if err := d.ensureAccessToken(); err != nil {
		return nil, err
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, apiURL, body)
	if err != nil {
		return nil, err
	}
	d.setCommonHeaders(req)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var base struct {
		Errno  int    `json:"errno"`
		ErrMsg string `json:"errmsg"`
		ShowMsg string `json:"show_msg"`
	}
	_ = json.Unmarshal(raw, &base)
	if base.Errno != 0 {
		return nil, baiduErrWithMsg(base.Errno, firstNonEmpty(base.ShowMsg, base.ErrMsg))
	}
	return raw, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func baiduErrWithMsg(errno int, msg string) error {
	switch errno {
	case -8, 10, 31190:
		return ErrExists
	case -7, -9:
		return ErrNotFound
	}
	if msg != "" {
		return fmt.Errorf("百度网盘 API 错误 errno=%d: %s", errno, msg)
	}
	return baiduErr(errno)
}

func baiduErr(errno int) error {
	switch errno {
	case 2:
		return fmt.Errorf("百度网盘 API 参数错误(errno=2)，请检查文件 ID、分享有效期或重新授权网盘")
	case -8, 10, 31190:
		return ErrExists
	case -7, -9:
		return ErrNotFound
	default:
		return fmt.Errorf("百度网盘 API 错误 errno=%d", errno)
	}
}

func (d *BaiduPanDriver) listRemote(remoteDir string) ([]baiduPanEntry, error) {
	remoteDir = NormalizeVirtual(remoteDir)
	q := url.Values{
		"method":       {"list"},
		"access_token": {d.cfg.AccessToken},
		"order":        {"name"},
		"desc":         {"0"},
		"start":        {"0"},
		"limit":        {"1000"},
	}
	apiURL := baiduPanAPIBase + "?dir=" + baiduEncodePath(remoteDir) + "&" + q.Encode()
	raw, err := d.apiRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	var resp baiduPanResponse
	if json.Unmarshal(raw, &resp) != nil {
		return nil, fmt.Errorf("解析百度网盘列表失败")
	}
	return resp.List, nil
}

func (d *BaiduPanDriver) statRemote(remotePath string) (*baiduPanEntry, error) {
	remotePath = NormalizeVirtual(remotePath)
	parent := path.Dir(remotePath)
	if parent == "." {
		parent = "/"
	}
	name := path.Base(remotePath)
	items, err := d.listRemote(parent)
	if err != nil {
		return nil, err
	}
	for i := range items {
		item := &items[i]
		if NormalizeVirtual(item.Path) == remotePath {
			return item, nil
		}
	}
	for i := range items {
		if items[i].ServerFilename == name {
			return &items[i], nil
		}
	}
	return nil, ErrNotFound
}

func baiduHasShareScope(scope string) bool {
	for _, part := range strings.Fields(strings.TrimSpace(scope)) {
		if part == "share" {
			return true
		}
	}
	return false
}

func baiduShareScopeError() error {
	return fmt.Errorf("百度网盘分享 API 不可用：当前 token 未含 share 权限，或应用为个人开发者（分享 API 通常仅企业开放）。请重新 OAuth 授权，或使用平台分享")
}

// RefreshBaiduOAuthToken 刷新百度 OAuth 并返回 scope（供授权回调保存）。
func RefreshBaiduOAuthToken(refreshToken, clientID, clientSecret string) (accessToken, newRefresh, scope string, err error) {
	q := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
	}
	req, err := http.NewRequest(http.MethodGet, baiduOAuthTokenURL+"?"+q.Encode(), nil)
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("User-Agent", baiduPanUserAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", "", err
	}
	var data struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	if json.Unmarshal(body, &data) != nil {
		return "", "", "", fmt.Errorf("刷新百度 token 失败")
	}
	if data.Error != "" {
		return "", "", "", fmt.Errorf("刷新百度 token 失败: %s", data.ErrorDesc)
	}
	if data.AccessToken == "" {
		return "", "", "", fmt.Errorf("刷新百度 token 失败: 空 access_token")
	}
	return data.AccessToken, data.RefreshToken, strings.TrimSpace(data.Scope), nil
}

func (d *BaiduPanDriver) ensureShareScope() error {
	if baiduHasShareScope(d.cfg.OAuthScope) {
		return nil
	}
	// 强制刷新一次以同步 token 实际 scope
	d.cfg.TokenExpiry = ""
	if err := d.ensureAccessToken(); err != nil {
		return err
	}
	if baiduHasShareScope(d.cfg.OAuthScope) {
		return nil
	}
	return baiduShareScopeError()
}

func (d *BaiduPanDriver) resolveFSID(remotePath string) (int64, error) {
	entry, err := d.statRemote(remotePath)
	if err != nil {
		return 0, err
	}
	if fsid := entry.getFSID(); fsid > 0 {
		return fsid, nil
	}
	return d.fileMetaFSID(remotePath)
}

func (d *BaiduPanDriver) fileMetaFSID(remotePath string) (int64, error) {
	remotePath = NormalizeVirtual(remotePath)
	name := path.Base(remotePath)
	parent := path.Dir(remotePath)
	if parent == "." {
		parent = "/"
	}
	q := url.Values{
		"method":       {"search"},
		"access_token": {d.cfg.AccessToken},
		"key":          {name},
		"recursion":    {"0"},
		"page":         {"1"},
		"num":          {"100"},
	}
	apiURL := baiduPanAPIBase + "?dir=" + baiduEncodePath(parent) + "&" + q.Encode()
	raw, err := d.apiRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return 0, fmt.Errorf("无法获取文件 fsid: %w", err)
	}
	var resp baiduPanResponse
	if json.Unmarshal(raw, &resp) != nil {
		return 0, fmt.Errorf("无法解析文件 fsid")
	}
	for i := range resp.List {
		if NormalizeVirtual(resp.List[i].Path) == remotePath {
			if fsid := resp.List[i].getFSID(); fsid > 0 {
				return fsid, nil
			}
		}
	}
	return 0, fmt.Errorf("无法获取文件 fsid，请确认文件存在于百度网盘")
}

func baiduEntryToItem(entry baiduPanEntry, virtualPath string) FileItem {
	isDir := entry.IsDir == 1
	item := FileItem{
		Name:     entry.ServerFilename,
		Path:     virtualPath,
		Size:     entry.Size,
		IsDir:    isDir,
		Modified: time.Unix(entry.ServerMTime, 0).UTC(),
	}
	if !isDir {
		item.MimeType = mime.TypeByExtension(filepath.Ext(entry.ServerFilename))
	}
	return item
}

func (d *BaiduPanDriver) List(dirPath string) ([]FileItem, error) {
	remoteDir := d.remotePath(dirPath)
	entries, err := d.listRemote(remoteDir)
	if err != nil {
		return nil, err
	}
	items := make([]FileItem, 0, len(entries))
	for _, entry := range entries {
		vpath := d.virtualPath(entry.Path)
		items = append(items, baiduEntryToItem(entry, vpath))
	}
	return items, nil
}

func (d *BaiduPanDriver) Mkdir(dirPath string) error {
	remoteDir := d.remotePath(dirPath)
	form := url.Values{
		"path":  {remoteDir},
		"isdir": {"1"},
		"rtype": {"0"},
	}
	q := url.Values{
		"method":       {"create"},
		"access_token": {d.cfg.AccessToken},
	}
	_, err := d.apiRequest(http.MethodPost, baiduPanAPIBase+"?"+q.Encode(), form)
	return err
}

func (d *BaiduPanDriver) MkdirAll(dirPath string) error {
	dirPath = NormalizeVirtual(dirPath)
	if dirPath == "/" {
		return nil
	}
	for _, p := range AncestorsVirtual(dirPath) {
		if err := d.Mkdir(p); err != nil {
			if !errors.Is(err, ErrExists) {
				return err
			}
		}
	}
	return nil
}

func baiduBlockMD5(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

func (d *BaiduPanDriver) uploadAt(remotePath string, data []byte) error {
	remotePath = NormalizeVirtual(remotePath)
	if err := d.validateUploadPath(remotePath); err != nil {
		return err
	}
	parent := path.Dir(remotePath)
	if parent != "/" && parent != "." {
		if err := d.MkdirAll(d.virtualPath(parent)); err != nil {
			return err
		}
	}

	chunks := splitBaiduChunks(data)
	blockMD5s := make([]string, len(chunks))
	for i, chunk := range chunks {
		blockMD5s[i] = baiduBlockMD5(chunk)
	}
	blockJSON, _ := json.Marshal(blockMD5s)

	form := url.Values{
		"path":       {remotePath},
		"size":       {strconv.Itoa(len(data))},
		"isdir":      {"0"},
		"autoinit":   {"1"},
		"rtype":      {"1"},
		"block_list": {string(blockJSON)},
	}
	q := url.Values{
		"method":       {"precreate"},
		"access_token": {d.cfg.AccessToken},
	}
	raw, err := d.apiRequest(http.MethodPost, baiduPanAPIBase+"?"+q.Encode(), form)
	if err != nil {
		return err
	}
	var pre baiduPrecreateResp
	if json.Unmarshal(raw, &pre) != nil || pre.UploadID == "" {
		return fmt.Errorf("百度网盘预上传失败")
	}

	needUpload := pre.ReturnType != 2 && len(pre.BlockList) > 0
	if pre.ReturnType != 2 && len(pre.BlockList) == 0 && len(chunks) > 0 {
		needUpload = true
		for i := range chunks {
			pre.BlockList = append(pre.BlockList, i)
		}
	}
	if needUpload {
		uploadHost, err := d.locateUploadServer(remotePath, pre.UploadID)
		if err != nil {
			return err
		}
		for _, partSeq := range pre.BlockList {
			if partSeq < 0 || partSeq >= len(chunks) {
				continue
			}
			if err := d.uploadChunk(uploadHost, remotePath, pre.UploadID, partSeq, chunks[partSeq]); err != nil {
				return err
			}
		}
	}

	createForm := url.Values{
		"path":       {remotePath},
		"size":       {strconv.Itoa(len(data))},
		"isdir":      {"0"},
		"rtype":      {"3"},
		"uploadid":   {pre.UploadID},
		"block_list": {string(blockJSON)},
	}
	createQ := url.Values{
		"method":       {"create"},
		"access_token": {d.cfg.AccessToken},
	}
	_, err = d.apiRequest(http.MethodPost, baiduPanAPIBase+"?"+createQ.Encode(), createForm)
	return err
}

func splitBaiduChunks(data []byte) [][]byte {
	if len(data) == 0 {
		return [][]byte{{}}
	}
	var chunks [][]byte
	for off := 0; off < len(data); off += baiduPanChunkSize {
		end := off + baiduPanChunkSize
		if end > len(data) {
			end = len(data)
		}
		chunks = append(chunks, data[off:end])
	}
	return chunks
}

func baiduNormalizeUploadHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return "https://d.pcs.baidu.com"
	}
	if !strings.HasPrefix(host, "http://") && !strings.HasPrefix(host, "https://") {
		host = "https://" + host
	}
	u, err := url.Parse(host)
	if err != nil || u.Host == "" {
		return "https://d.pcs.baidu.com"
	}
	scheme := u.Scheme
	if scheme != "https" && scheme != "http" {
		scheme = "https"
	}
	if scheme == "http" {
		scheme = "https"
	}
	return scheme + "://" + u.Host
}

func (d *BaiduPanDriver) locateUploadServer(remotePath, uploadID string) (string, error) {
	if err := d.ensureAccessToken(); err != nil {
		return "", err
	}
	q := url.Values{
		"method":         {"locateupload"},
		"appid":          {baiduPanAppID},
		"access_token":   {d.cfg.AccessToken},
		"path":           {remotePath},
		"uploadid":       {uploadID},
		"upload_version": {"2.0"},
	}
	req, err := http.NewRequest(http.MethodGet, baiduPanLocateBase+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	d.setCommonHeaders(req)
	resp, err := d.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var out struct {
		Errno   int `json:"error_code"`
		Servers []struct {
			Server string `json:"server"`
		} `json:"servers"`
		Host string `json:"host"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return baiduNormalizeUploadHost(""), nil
	}
	for _, s := range out.Servers {
		if s.Server != "" {
			return baiduNormalizeUploadHost(s.Server), nil
		}
	}
	if out.Host != "" {
		return baiduNormalizeUploadHost(out.Host), nil
	}
	return baiduNormalizeUploadHost(""), nil
}

func (d *BaiduPanDriver) uploadChunk(uploadHost, remotePath, uploadID string, partSeq int, data []byte) error {
	if err := d.ensureAccessToken(); err != nil {
		return err
	}
	base := baiduNormalizeUploadHost(uploadHost)
	uploadURL := base + "/rest/2.0/pcs/superfile2?method=upload" +
		"&access_token=" + url.QueryEscape(d.cfg.AccessToken) +
		"&type=tmpfile" +
		"&path=" + baiduEncodePath(remotePath) +
		"&uploadid=" + url.QueryEscape(uploadID) +
		"&partseq=" + strconv.Itoa(partSeq)

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", "chunk")
	if err != nil {
		return err
	}
	if _, err := part.Write(data); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, uploadURL, &body)
	if err != nil {
		return err
	}
	d.setCommonHeaders(req)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var out struct {
		Errno int    `json:"errno"`
		Error string `json:"error_msg"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return fmt.Errorf("百度网盘分片上传失败: %s", strings.TrimSpace(string(raw)))
	}
	if out.Errno != 0 {
		if out.Error != "" {
			return fmt.Errorf("百度网盘分片上传失败: %s (errno=%d)", out.Error, out.Errno)
		}
		return fmt.Errorf("百度网盘分片上传失败 errno=%d", out.Errno)
	}
	return nil
}

func (d *BaiduPanDriver) SaveFile(dirPath, filename string, data []byte) error {
	return d.SaveFileAt(JoinVirtual(dirPath, filename), data)
}

func (d *BaiduPanDriver) SaveFileAt(virtualPath string, data []byte) error {
	return d.SaveFileStream(virtualPath, bytes.NewReader(data), int64(len(data)))
}

func (d *BaiduPanDriver) SaveFileStream(virtualPath string, r io.Reader, size int64) error {
	data, err := ReadAllSized(r, size)
	if err != nil {
		return err
	}
	return d.uploadAt(d.remotePath(virtualPath), data)
}

func (d *BaiduPanDriver) fileManager(opera string, filelist string) error {
	q := url.Values{
		"method":       {"filemanager"},
		"opera":        {opera},
		"access_token": {d.cfg.AccessToken},
	}
	form := url.Values{"filelist": {filelist}}
	_, err := d.apiRequest(http.MethodPost, baiduPanAPIBase+"?"+q.Encode(), form)
	return err
}

func (d *BaiduPanDriver) Delete(paths []string) error {
	remotePaths := make([]string, 0, len(paths))
	for _, p := range paths {
		remotePaths = append(remotePaths, d.remotePath(p))
	}
	payload, err := json.Marshal(remotePaths)
	if err != nil {
		return err
	}
	return d.fileManager("delete", string(payload))
}

func (d *BaiduPanDriver) Rename(oldPath, newPath string) error {
	oldRemote := d.remotePath(oldPath)
	newRemote := d.remotePath(newPath)
	newName := path.Base(newRemote)
	payload, err := json.Marshal([]map[string]string{
		{"path": oldRemote, "newname": newName},
	})
	if err != nil {
		return err
	}
	return d.fileManager("rename", string(payload))
}

func (d *BaiduPanDriver) Copy(srcPath, destDir string) error {
	srcRemote := d.remotePath(srcPath)
	destRemote := d.remotePath(JoinVirtual(destDir, BaseName(srcPath)))
	payload, err := json.Marshal([]map[string]string{
		{"path": srcRemote, "dest": path.Dir(destRemote), "newname": path.Base(destRemote), "ondup": "fail"},
	})
	if err != nil {
		return err
	}
	return d.fileManager("copy", string(payload))
}

func (d *BaiduPanDriver) Move(srcPath, destDir string) error {
	srcRemote := d.remotePath(srcPath)
	destRemote := d.remotePath(destDir)
	payload, err := json.Marshal([]map[string]string{
		{"path": srcRemote, "dest": destRemote, "newname": BaseName(srcPath), "ondup": "fail"},
	})
	if err != nil {
		return err
	}
	return d.fileManager("move", string(payload))
}

func (d *BaiduPanDriver) downloadLink(entry *baiduPanEntry) (string, error) {
	fsid := entry.getFSID()
	if fsid == 0 {
		return "", fmt.Errorf("获取百度网盘下载链接失败: 无效 fsid")
	}
	fsids := fmt.Sprintf("[%d]", fsid)
	q := url.Values{
		"method":       {"filemetas"},
		"access_token": {d.cfg.AccessToken},
		"fsids":        {fsids},
		"dlink":        {"1"},
	}
	raw, err := d.apiRequest(http.MethodGet, baiduPanAPIBase+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Info []struct {
			Dlink string `json:"dlink"`
		} `json:"info"`
	}
	if json.Unmarshal(raw, &resp) != nil || len(resp.Info) == 0 || resp.Info[0].Dlink == "" {
		return "", fmt.Errorf("获取百度网盘下载链接失败")
	}
	return resp.Info[0].Dlink, nil
}

func (d *BaiduPanDriver) readAll(remotePath string) ([]byte, *FileItem, error) {
	entry, err := d.statRemote(remotePath)
	if err != nil {
		return nil, nil, err
	}
	if entry.IsDir == 1 {
		return nil, nil, ErrNotFound
	}
	dlink, err := d.downloadLink(entry)
	if err != nil {
		return nil, nil, err
	}
	downloadURL := dlink
	if !strings.Contains(downloadURL, "access_token=") {
		sep := "?"
		if strings.Contains(downloadURL, "?") {
			sep = "&"
		}
		downloadURL += sep + "access_token=" + url.QueryEscape(d.cfg.AccessToken)
	}
	req, err := http.NewRequest(http.MethodGet, downloadURL, nil)
	if err != nil {
		return nil, nil, err
	}
	d.setCommonHeaders(req)
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	item := baiduEntryToItem(*entry, d.virtualPath(entry.Path))
	return data, &item, nil
}

func (d *BaiduPanDriver) Open(filePath string) (string, *FileItem, error) {
	return "", nil, ErrUnsupported
}

func (d *BaiduPanDriver) ReadFile(filePath string) (io.ReadCloser, *FileItem, error) {
	data, item, err := d.readAll(d.remotePath(filePath))
	if err != nil {
		return nil, nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), item, nil
}

func baiduSharePassword() string {
	const chars = "0123456789abcdefghijklmnopqrstuvwxyz"
	out := make([]byte, 4)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			out[i] = chars[i%len(chars)]
			continue
		}
		out[i] = chars[n.Int64()]
	}
	return string(out)
}

func baiduNormalizeSharePeriod(days int) int {
	switch {
	case days == 0:
		return 0
	case days <= 1:
		return 1
	case days <= 7:
		return 7
	case days <= 30:
		return 30
	default:
		return 365
	}
}

func (d *BaiduPanDriver) CreateCloudShare(virtualPath string, periodDays int, password string) (CloudShareResult, error) {
	if err := d.ensureShareScope(); err != nil {
		return CloudShareResult{}, err
	}
	if periodDays <= 0 {
		periodDays = 7
	}
	periodDays = baiduNormalizeSharePeriod(periodDays)
	password = strings.TrimSpace(password)
	if password == "" {
		password = baiduSharePassword()
	}
	if len(password) != 4 {
		return CloudShareResult{}, fmt.Errorf("百度网盘分享密码必须为 4 位")
	}

	remotePath := d.remotePath(virtualPath)
	fsid, err := d.resolveFSID(remotePath)
	if err != nil {
		return CloudShareResult{}, err
	}
	if fsid <= 0 {
		return CloudShareResult{}, fmt.Errorf("无法获取百度网盘文件 ID")
	}

	fsidJSON, err := json.Marshal([]string{strconv.FormatInt(fsid, 10)})
	if err != nil {
		return CloudShareResult{}, err
	}
	form := url.Values{
		"fsid_list": {string(fsidJSON)},
		"period":    {strconv.Itoa(periodDays)},
		"pwd":       {password},
	}
	raw, err := d.shareAPIRequest("set", form)
	if err != nil {
		if raw2, err2 := d.shareAPIRequest("rapidshare", form); err2 == nil {
			raw = raw2
			err = nil
		} else if strings.Contains(err.Error(), "errno=2") || strings.Contains(err2.Error(), "errno=2") {
			return CloudShareResult{}, baiduShareScopeError()
		} else {
			return CloudShareResult{}, err
		}
	}
	var resp struct {
		Errno    int    `json:"errno"`
		Link     string `json:"link"`
		ShortURL string `json:"shorturl"`
		ShortURL2 string `json:"short_url"`
		Pwd      string `json:"pwd"`
	}
	if json.Unmarshal(raw, &resp) != nil || resp.Link == "" {
		if resp.Errno == 2 {
			return CloudShareResult{}, baiduShareScopeError()
		}
		return CloudShareResult{}, fmt.Errorf("创建百度网盘分享失败")
	}
	link := resp.Link
	if resp.ShortURL != "" {
		link = resp.ShortURL
	} else if resp.ShortURL2 != "" {
		link = resp.ShortURL2
	}
	outPwd := password
	if resp.Pwd != "" {
		outPwd = resp.Pwd
	}
	return CloudShareResult{
		Link:     link,
		ShortURL: firstNonEmpty(resp.ShortURL, resp.ShortURL2),
		Password: outPwd,
		Period:   periodDays,
		Provider: "baidu_pan",
	}, nil
}

func (d *BaiduPanDriver) shareAPIRequest(method string, form url.Values) ([]byte, error) {
	if err := d.ensureAccessToken(); err != nil {
		return nil, err
	}
	q := url.Values{
		"method":       {method},
		"access_token": {d.cfg.AccessToken},
	}
	req, err := http.NewRequest(http.MethodPost, baiduPanShareBase+"?"+q.Encode(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	d.setCommonHeaders(req)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var base struct {
		Errno   int    `json:"errno"`
		ErrMsg  string `json:"errmsg"`
		ShowMsg string `json:"show_msg"`
	}
	_ = json.Unmarshal(raw, &base)
	if base.Errno != 0 {
		if base.Errno == 2 {
			return raw, baiduShareScopeError()
		}
		return raw, baiduErrWithMsg(base.Errno, firstNonEmpty(base.ShowMsg, base.ErrMsg))
	}
	return raw, nil
}

func (d *BaiduPanDriver) Test() error {
	_, err := d.List("/")
	return err
}

func (d *BaiduPanDriver) CloudAccountInfo() (CloudAccountInfo, error) {
	if d.cfg.OAuthScope == "" && strings.TrimSpace(d.cfg.RefreshToken) != "" {
		d.cfg.TokenExpiry = ""
		_ = d.ensureAccessToken()
	}
	info := CloudAccountInfo{
		Provider:     "baidu_pan",
		OAuthScope:   d.cfg.OAuthScope,
		ShareCapable: baiduHasShareScope(d.cfg.OAuthScope),
	}
	if name := strings.TrimSpace(d.cfg.AccountName); name != "" {
		info.AccountName = name
	}

	q := url.Values{
		"method":       {"uinfo"},
		"access_token": {d.cfg.AccessToken},
	}
	raw, err := d.apiRequest(http.MethodGet, baiduPanNASBase+"?"+q.Encode(), nil)
	if err == nil {
		var uinfo struct {
			BaiduName   string `json:"baidu_name"`
			NetdiskName string `json:"netdisk_name"`
			AvatarURL   string `json:"avatar_url"`
			VipType     int    `json:"vip_type"`
		}
		if json.Unmarshal(raw, &uinfo) == nil {
			if uinfo.BaiduName != "" {
				info.AccountName = uinfo.BaiduName
			} else if uinfo.NetdiskName != "" {
				info.AccountName = uinfo.NetdiskName
			}
			info.AvatarURL = uinfo.AvatarURL
			info.VipType = uinfo.VipType
		}
	}

	quotaQ := url.Values{
		"access_token": {d.cfg.AccessToken},
		"checkfree":    {"1"},
		"checkexpire":  {"1"},
	}
	quotaRaw, err := d.apiRequest(http.MethodGet, baiduPanQuotaBase+"?"+quotaQ.Encode(), nil)
	if err != nil {
		if info.AccountName == "" {
			return info, err
		}
		return info, nil
	}
	var quota struct {
		Total int64 `json:"total"`
		Used  int64 `json:"used"`
		Free  int64 `json:"free"`
	}
	if json.Unmarshal(quotaRaw, &quota) != nil {
		return info, fmt.Errorf("解析百度网盘容量信息失败")
	}
	info.TotalBytes = quota.Total
	info.UsedBytes = quota.Used
	info.FreeBytes = quota.Free
	if info.AccountName == "" {
		info.AccountName = "百度网盘用户"
	}
	return info, nil
}

var _ CloudShareDriver = (*BaiduPanDriver)(nil)
var _ CloudAccountDriver = (*BaiduPanDriver)(nil)
