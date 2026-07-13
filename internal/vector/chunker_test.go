package vector

import "testing"

func TestChunkText(t *testing.T) {
	text := string([]rune{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'})
	chunks := ChunkText(text, 4, 1)
	if len(chunks) < 2 {
		t.Fatalf("expected multiple chunks, got %d", len(chunks))
	}
	if chunks[0].CharStart != 0 {
		t.Fatalf("first chunk start=0, got %d", chunks[0].CharStart)
	}
}
