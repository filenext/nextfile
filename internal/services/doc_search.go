package services

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/filenext/nextfile/internal/models"
)

type DocTextMatch struct {
	Filename string `json:"filename"`
	Path     string `json:"path"`
	Snippet  string `json:"snippet"`
	Score    int    `json:"score"`
}

func SearchTextInDocs(docs []models.AgentDocument, query string) []DocTextMatch {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil
	}
	terms := splitSearchTerms(query)
	if len(terms) == 0 {
		return nil
	}
	out := make([]DocTextMatch, 0)
	for _, doc := range docs {
		if doc.Status != "ready" || doc.Content == "" {
			continue
		}
		lower := strings.ToLower(doc.Content)
		score := 0
		for _, t := range terms {
			if strings.Contains(lower, strings.ToLower(t)) {
				score++
			}
		}
		if score == 0 {
			continue
		}
		snippet := extractSnippet(doc.Content, terms[0])
		out = append(out, DocTextMatch{
			Filename: doc.Filename,
			Path:     doc.Path,
			Snippet:  snippet,
			Score:    score,
		})
	}
	// simple sort by score desc
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Score > out[i].Score {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

func splitSearchTerms(query string) []string {
	parts := strings.FieldsFunc(query, func(r rune) bool {
		return unicode.IsSpace(r) || r == '，' || r == '。' || r == '、'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if len([]rune(p)) >= 2 {
			out = append(out, p)
		}
	}
	if len(out) == 0 && len([]rune(query)) >= 2 {
		out = append(out, query)
	}
	return out
}

func extractSnippet(content, term string) string {
	lower := strings.ToLower(content)
	idx := strings.Index(lower, strings.ToLower(term))
	if idx < 0 {
		runes := []rune(content)
		if len(runes) <= 120 {
			return string(runes)
		}
		return string(runes[:120]) + "…"
	}
	start := idx - 40
	if start < 0 {
		start = 0
	}
	end := idx + len(term) + 80
	if end > len(content) {
		end = len(content)
	}
	snippet := content[start:end]
	if start > 0 {
		snippet = "…" + snippet
	}
	if end < len(content) {
		snippet += "…"
	}
	return snippet
}

func BuildLocationPrompt(matches []DocTextMatch) string {
	if len(matches) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("以下是在当前目录索引文档中检索到的可能原文位置：\n\n")
	for i, m := range matches {
		sb.WriteString("### 匹配 ")
		sb.WriteString(strconv.Itoa(i + 1))
		sb.WriteString(": ")
		sb.WriteString(m.Filename)
		sb.WriteString(" (")
		sb.WriteString(m.Path)
		sb.WriteString(")\n")
		sb.WriteString(m.Snippet)
		sb.WriteString("\n\n")
	}
	return sb.String()
}
