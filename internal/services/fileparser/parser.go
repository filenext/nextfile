package fileparser

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const MaxExtractBytes = 512 * 1024

var textExts = map[string]bool{
	".txt": true, ".md": true, ".markdown": true, ".json": true, ".csv": true,
	".xml": true, ".html": true, ".htm": true, ".yaml": true, ".yml": true,
	".log": true, ".ini": true, ".cfg": true, ".conf": true, ".env": true,
	".go": true, ".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true,
	".vue": true, ".css": true, ".scss": true, ".sql": true, ".sh": true,
	".java": true, ".c": true, ".cpp": true, ".h": true, ".rs": true,
}

// 即使字节像文本，也不应整文件塞进问答上下文（图标、安装包等）。
var skipTextGuessExts = map[string]bool{
	".svg": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".webp": true, ".ico": true, ".bmp": true, ".pkg": true, ".dmg": true,
	".exe": true, ".zip": true, ".rar": true, ".7z": true, ".db": true,
	".sqlite": true, ".sqlite3": true, ".woff": true, ".woff2": true,
	".ttf": true, ".otf": true, ".mp3": true, ".mp4": true, ".mov": true,
}

func Extract(filename string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("文件为空")
	}
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".docx":
		return extractDocx(data)
	case ".pdf":
		return extractPDF(data)
	default:
		if skipTextGuessExts[ext] {
			return "", fmt.Errorf("暂不支持解析 %s 格式，请上传 txt/md/docx/pdf/csv/json 等文本类文件", ext)
		}
		if textExts[ext] || isLikelyText(data) {
			return clipUTF8(data), nil
		}
		return "", fmt.Errorf("暂不支持解析 %s 格式，请上传 txt/md/docx/pdf/csv/json 等文本类文件", ext)
	}
}

func isLikelyText(data []byte) bool {
	if len(data) > 8192 {
		data = data[:8192]
	}
	if !utf8.Valid(data) {
		return false
	}
	nonPrint := 0
	for _, b := range data {
		if b < 32 && b != '\n' && b != '\r' && b != '\t' {
			nonPrint++
		}
	}
	return nonPrint*10 < len(data)
}

func clipUTF8(data []byte) string {
	if len(data) > MaxExtractBytes {
		data = data[:MaxExtractBytes]
	}
	return strings.TrimSpace(string(data))
}

func extractDocx(data []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("docx 解析失败: %w", err)
	}
	var docXML io.ReadCloser
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			docXML, err = f.Open()
			if err != nil {
				return "", err
			}
			break
		}
	}
	if docXML == nil {
		return "", fmt.Errorf("docx 缺少 document.xml")
	}
	defer docXML.Close()
	raw, err := io.ReadAll(docXML)
	if err != nil {
		return "", err
	}
	return clipUTF8([]byte(extractDocxText(raw))), nil
}

func extractDocxText(raw []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var parts []string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "t" {
			var t string
			if err := dec.DecodeElement(&t, &se); err == nil && strings.TrimSpace(t) != "" {
				parts = append(parts, t)
			}
		}
	}
	return strings.Join(parts, "")
}

func extractPDF(data []byte) (string, error) {
	text := extractPDFSimple(data)
	text = strings.TrimSpace(text)
	if text == "" {
		return "", fmt.Errorf("PDF 未能提取文本，可能是扫描件或加密文件")
	}
	if len(text) > MaxExtractBytes {
		text = text[:MaxExtractBytes]
	}
	return text, nil
}

// extractPDFSimple extracts visible text from uncompressed PDF streams (no external deps).
func extractPDFSimple(data []byte) string {
	s := string(data)
	var parts []string
	for {
		i := strings.Index(s, "BT")
		if i < 0 {
			break
		}
		s = s[i+2:]
		j := strings.Index(s, "ET")
		if j < 0 {
			break
		}
		block := s[:j]
		s = s[j+2:]
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasSuffix(line, "Tj") || strings.HasSuffix(line, "TJ") {
				if q1 := strings.Index(line, "("); q1 >= 0 {
					rest := line[q1+1:]
					if q2 := strings.Index(rest, ")"); q2 >= 0 {
						parts = append(parts, unescapePDFString(rest[:q2]))
					}
				}
			}
		}
	}
	return strings.Join(parts, "")
}

func unescapePDFString(s string) string {
	s = strings.ReplaceAll(s, `\n`, "\n")
	s = strings.ReplaceAll(s, `\r`, "\r")
	s = strings.ReplaceAll(s, `\t`, "\t")
	s = strings.ReplaceAll(s, `\\`, `\`)
	s = strings.ReplaceAll(s, `\(`, "(")
	s = strings.ReplaceAll(s, `\)`, ")")
	return s
}
