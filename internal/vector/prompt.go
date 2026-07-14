package vector

import (
	"strings"
	"strconv"

	"github.com/filenext/nextfile/internal/models"
)

const maxChunkPromptRunes = 12000

func BuildChunkContextPrompt(chunks []models.DocumentChunk) string {
	if len(chunks) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("以下为向量检索命中的相关文档片段（已按权限过滤）。\n\n")
	used := 0
	for _, c := range chunks {
		header := "### 文件: " + c.Path + " [片段 " + strconv.Itoa(c.ChunkIndex+1) + "]\n"
		if used+len([]rune(header))+len([]rune(c.Content)) > maxChunkPromptRunes {
			break
		}
		sb.WriteString(header)
		sb.WriteString(c.Content)
		sb.WriteString("\n\n")
		used += len([]rune(header)) + len([]rune(c.Content))
	}
	return sb.String()
}
