package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"log"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/filenext/nextfile/internal/services"
	"github.com/filenext/nextfile/internal/settings"
	"github.com/filenext/nextfile/internal/storage"
)

func (s *Server) startS3(ctx context.Context, gw settings.Gateway) {
	addr := listenAddr(gw.S3)
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.serveS3)
	srv := &http.Server{Addr: addr, Handler: mux}
	s.mu.Lock()
	s.s3 = srv
	s.mu.Unlock()
	log.Printf("gateway: S3 API listening on %s", addr)
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("gateway: S3 stopped: %v", err)
	}
}

func (s *Server) serveS3(w http.ResponseWriter, r *http.Request) {
	sess, err := s.authS3(r)
	if err != nil {
		s3Err(w, "InvalidAccessKeyId", "Forbidden", http.StatusForbidden)
		return
	}
	sid := s.FS.DefaultStorageID()
	p := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	if p == "/" || p == "." {
		if r.Method == http.MethodGet {
			s.s3ListBuckets(w, sess, sid)
			return
		}
	}
	// path-style: /bucket/key...   bucket maps to storage root prefix /
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)
	bucket := parts[0]
	key := ""
	if len(parts) > 1 {
		key = parts[1]
	}
	_ = bucket
	objPath := "/" + strings.TrimPrefix(key, "/")
	if key == "" {
		objPath = "/"
	}

	switch r.Method {
	case http.MethodGet:
		if key == "" || strings.HasSuffix(r.URL.Path, "/") {
			s.s3ListObjects(w, sess, sid, objPath, r)
			return
		}
		s.s3GetObject(w, sess, sid, objPath)
	case http.MethodPut:
		if key == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.s3PutObject(w, r, sess, sid, objPath)
	case http.MethodDelete:
		if key == "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := s.FS.Delete(sess, sid, objPath); err != nil {
			s3MapErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodHead:
		it, err := s.FS.Stat(sess, sid, objPath)
		if err != nil {
			s3MapErr(w, err)
			return
		}
		w.Header().Set("Content-Length", itoa64(it.Size))
		w.WriteHeader(http.StatusOK)
	default:
		s3Err(w, "MethodNotAllowed", "not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) authS3(r *http.Request) (*Session, error) {
	// Prefer Bearer / X-API-Key PAT
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return s.FS.AuthenticatePAT(key)
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if services.IsPAT(tok) {
			return s.FS.AuthenticatePAT(tok)
		}
	}
	// AWS SigV4: Access Key = username, Secret = password (plaintext check via DB)
	ak, sk, ok := parseSigV4Keys(auth, r)
	if ok {
		// Try PAT as access key material
		if services.IsPAT(ak) {
			return s.FS.AuthenticatePAT(ak)
		}
		return s.FS.AuthenticatePassword(ak, sk)
	}
	// Query string style fallback: AWSAccessKeyId + unused signature (dev)
	if ak := r.URL.Query().Get("AWSAccessKeyId"); ak != "" {
		if services.IsPAT(ak) {
			return s.FS.AuthenticatePAT(ak)
		}
	}
	return nil, ErrAuth
}

func parseSigV4Keys(auth string, r *http.Request) (accessKey, secretHint string, ok bool) {
	// Authorization: AWS4-HMAC-SHA256 Credential=AKID/date/region/s3/aws4_request, ...
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256") {
		return "", "", false
	}
	credIdx := strings.Index(auth, "Credential=")
	if credIdx < 0 {
		return "", "", false
	}
	cred := auth[credIdx+len("Credential="):]
	if i := strings.IndexAny(cred, ", "); i >= 0 {
		cred = cred[:i]
	}
	ak := strings.SplitN(cred, "/", 2)[0]
	// Secret cannot be recovered from SigV4; for NextFile we also accept
	// X-Amz-Security-Token or custom header X-Nextfile-Secret for password.
	secret := r.Header.Get("X-Nextfile-Secret")
	if secret == "" {
		secret = r.URL.Query().Get("X-Nextfile-Secret")
	}
	// Soft path: if no secret header, treat access key as username and require
	// that clients use PAT as Credential access key instead.
	if secret == "" && services.IsPAT(ak) {
		return ak, "", true
	}
	if secret == "" {
		return ak, "", false
	}
	_ = hmac.New(sha256.New, []byte(secret))
	_ = hex.EncodeToString
	return ak, secret, true
}

func (s *Server) s3ListBuckets(w http.ResponseWriter, sess *Session, sid uint) {
	type bucket struct {
		Name         string `xml:"Name"`
		CreationDate string `xml:"CreationDate"`
	}
	type result struct {
		XMLName xml.Name `xml:"ListAllMyBucketsResult"`
		Xmlns   string   `xml:"xmlns,attr"`
		Buckets struct {
			Bucket []bucket `xml:"Bucket"`
		} `xml:"Buckets"`
	}
	out := result{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	out.Buckets.Bucket = []bucket{{
		Name:         "nextfile",
		CreationDate: time.Now().UTC().Format(time.RFC3339),
	}}
	writeXML(w, out)
	_ = sess
	_ = sid
}

func (s *Server) s3ListObjects(w http.ResponseWriter, sess *Session, sid uint, dir string, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	delimiter := r.URL.Query().Get("delimiter")
	listPath := "/"
	if prefix != "" {
		p := "/" + strings.TrimPrefix(prefix, "/")
		if strings.HasSuffix(prefix, "/") {
			listPath = strings.TrimSuffix(p, "/")
			if listPath == "" {
				listPath = "/"
			}
		} else {
			listPath = parentDir(p)
		}
	} else if dir != "" && dir != "/" {
		listPath = parentOrSelf(dir)
	}
	items, err := s.FS.List(sess, sid, listPath)
	if err != nil {
		s3MapErr(w, err)
		return
	}

	type content struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		Size         int64  `xml:"Size"`
	}
	type commonPrefix struct {
		Prefix string `xml:"Prefix"`
	}
	type listItem struct {
		key     string
		isPref  bool
		content content
	}
	type result struct {
		XMLName               xml.Name       `xml:"ListBucketResult"`
		Xmlns                 string         `xml:"xmlns,attr"`
		Name                  string         `xml:"Name"`
		Prefix                string         `xml:"Prefix"`
		Delimiter             string         `xml:"Delimiter,omitempty"`
		MaxKeys               int            `xml:"MaxKeys"`
		KeyCount              int            `xml:"KeyCount"`
		IsTruncated           bool           `xml:"IsTruncated"`
		Marker                string         `xml:"Marker,omitempty"`
		NextMarker            string         `xml:"NextMarker,omitempty"`
		ContinuationToken     string         `xml:"ContinuationToken,omitempty"`
		NextContinuationToken string         `xml:"NextContinuationToken,omitempty"`
		StartAfter            string         `xml:"StartAfter,omitempty"`
		Contents              []content      `xml:"Contents"`
		CommonPrefixes        []commonPrefix `xml:"CommonPrefixes"`
	}

	maxKeys := 1000
	if v := strings.TrimSpace(r.URL.Query().Get("max-keys")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			maxKeys = n
		}
	}
	if maxKeys < 1 {
		maxKeys = 1
	}
	if maxKeys > 1000 {
		maxKeys = 1000
	}

	marker := r.URL.Query().Get("marker")
	contToken := r.URL.Query().Get("continuation-token")
	startAfter := r.URL.Query().Get("start-after")
	after := marker
	if after == "" {
		after = contToken
	}
	if after == "" {
		after = startAfter
	}
	listV2 := r.URL.Query().Get("list-type") == "2" || contToken != "" || startAfter != ""

	pref := strings.TrimPrefix(prefix, "/")
	all := make([]listItem, 0, len(items))
	for _, it := range items {
		key := strings.TrimPrefix(it.Path, "/")
		if pref != "" && !strings.HasPrefix(key, pref) {
			continue
		}
		if it.IsDir {
			cp := key
			if !strings.HasSuffix(cp, "/") {
				cp += "/"
			}
			if delimiter == "/" {
				all = append(all, listItem{key: cp, isPref: true})
			} else {
				all = append(all, listItem{
					key: cp,
					content: content{
						Key:          cp,
						LastModified: it.Modified.UTC().Format(time.RFC3339),
						Size:         0,
					},
				})
			}
			continue
		}
		all = append(all, listItem{
			key: key,
			content: content{
				Key:          key,
				LastModified: it.Modified.UTC().Format(time.RFC3339),
				Size:         it.Size,
			},
		})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].key < all[j].key })

	start := 0
	if after != "" {
		for start < len(all) && all[start].key <= after {
			start++
		}
	}
	end := start + maxKeys
	if end > len(all) {
		end = len(all)
	}
	page := all[start:end]
	truncated := end < len(all)

	out := result{
		Xmlns:     "http://s3.amazonaws.com/doc/2006-03-01/",
		Name:      "nextfile",
		Prefix:    strings.TrimPrefix(prefix, "/"),
		Delimiter: delimiter,
		MaxKeys:   maxKeys,
		KeyCount:  len(page),
		IsTruncated: truncated,
	}
	if listV2 {
		out.ContinuationToken = contToken
		out.StartAfter = startAfter
		if truncated && len(page) > 0 {
			out.NextContinuationToken = page[len(page)-1].key
		}
	} else {
		out.Marker = marker
		if truncated && len(page) > 0 {
			out.NextMarker = page[len(page)-1].key
		}
	}
	for _, it := range page {
		if it.isPref {
			out.CommonPrefixes = append(out.CommonPrefixes, commonPrefix{Prefix: it.key})
		} else {
			out.Contents = append(out.Contents, it.content)
		}
	}
	writeXML(w, out)
}

func (s *Server) s3GetObject(w http.ResponseWriter, sess *Session, sid uint, objPath string) {
	rc, item, err := s.FS.Read(sess, sid, objPath)
	if err != nil {
		s3MapErr(w, err)
		return
	}
	defer rc.Close()
	if item != nil {
		w.Header().Set("Content-Length", itoa64(item.Size))
		if item.MimeType != "" {
			w.Header().Set("Content-Type", item.MimeType)
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) s3PutObject(w http.ResponseWriter, r *http.Request, sess *Session, sid uint, objPath string) {
	defer r.Body.Close()
	// 流式落盘；同时算 ETag（SHA256）
	h := sha256.New()
	body := io.TeeReader(r.Body, h)
	size := r.ContentLength
	if err := s.FS.Write(sess, sid, objPath, body, size); err != nil {
		s3MapErr(w, err)
		return
	}
	w.Header().Set("ETag", `"`+hex.EncodeToString(h.Sum(nil))+`"`)
	w.WriteHeader(http.StatusOK)
}

func s3MapErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrPermission):
		s3Err(w, "AccessDenied", "access denied", http.StatusForbidden)
	case errors.Is(err, ErrNotFound):
		s3Err(w, "NoSuchKey", "not found", http.StatusNotFound)
	case errors.Is(err, ErrAuth):
		s3Err(w, "InvalidAccessKeyId", "forbidden", http.StatusForbidden)
	default:
		s3Err(w, "InternalError", err.Error(), http.StatusInternalServerError)
	}
}

func parentOrSelf(dir string) string {
	dir = storage.NormalizeVirtual(dir)
	return dir
}

func writeXML(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/xml")
	enc := xml.NewEncoder(w)
	_ = enc.Encode(v)
}

func s3Err(w http.ResponseWriter, code, msg string, status int) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	type errXML struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}
	_ = xml.NewEncoder(w).Encode(errXML{Code: code, Message: msg})
}

func itoa64(n int64) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.TrimLeft(fmtInt(n), " "), " ", ""))
}

func fmtInt(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [32]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
