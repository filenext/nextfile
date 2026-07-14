package services

import "testing"

func TestTotalChunks(t *testing.T) {
	if got := TotalChunks(0, DefaultChunkSize); got != 1 {
		t.Fatalf("empty file chunks=%d", got)
	}
	if got := TotalChunks(DefaultChunkSize, DefaultChunkSize); got != 1 {
		t.Fatalf("exact one chunk=%d", got)
	}
	if got := TotalChunks(DefaultChunkSize+1, DefaultChunkSize); got != 2 {
		t.Fatalf("spill over=%d", got)
	}
}

func TestExpectedChunkSize(t *testing.T) {
	size := int64(10)
	cs := int64(4)
	total := TotalChunks(size, cs)
	if total != 3 {
		t.Fatalf("total=%d", total)
	}
	if ExpectedChunkSize(size, cs, 0, total) != 4 {
		t.Fatal("chunk0")
	}
	if ExpectedChunkSize(size, cs, 1, total) != 4 {
		t.Fatal("chunk1")
	}
	if ExpectedChunkSize(size, cs, 2, total) != 2 {
		t.Fatal("chunk2 last")
	}
	if ExpectedChunkSize(size, cs, 3, total) != -1 {
		t.Fatal("oob")
	}
}

func TestClampChunkSize(t *testing.T) {
	if ClampChunkSize(0) != DefaultChunkSize {
		t.Fatal("default")
	}
	if ClampChunkSize(100) != MinChunkSize {
		t.Fatal("min")
	}
	if ClampChunkSize(MaxChunkSize+1) != MaxChunkSize {
		t.Fatal("max")
	}
}
