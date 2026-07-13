package vector

type TextChunk struct {
	Index     int
	Content   string
	CharStart int
	CharEnd   int
}

func ChunkText(text string, size, overlap int) []TextChunk {
	if size <= 0 {
		size = 800
	}
	if overlap < 0 || overlap >= size {
		overlap = 120
	}
	runes := []rune(text)
	if len(runes) == 0 {
		return nil
	}
	if len(runes) <= size {
		return []TextChunk{{Index: 0, Content: text, CharStart: 0, CharEnd: len(runes)}}
	}
	step := size - overlap
	if step <= 0 {
		step = size
	}
	out := make([]TextChunk, 0, len(runes)/step+1)
	for start := 0; start < len(runes); start += step {
		end := start + size
		if end > len(runes) {
			end = len(runes)
		}
		part := string(runes[start:end])
		out = append(out, TextChunk{
			Index:     len(out),
			Content:   part,
			CharStart: start,
			CharEnd:   end,
		})
		if end >= len(runes) {
			break
		}
	}
	return out
}
