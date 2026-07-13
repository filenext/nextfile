package agent

import (
	"strings"
	"testing"
)

func TestParseChatResponseOpenAI(t *testing.T) {
	raw := []byte(`{"model":"m1","choices":[{"message":{"role":"assistant","content":"你好，我是助手"}}]}`)
	content, model, err := parseChatResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if content != "你好，我是助手" || model != "m1" {
		t.Fatalf("got %q %q", content, model)
	}
}

func TestParseChatResponseReasoningOnly(t *testing.T) {
	raw := []byte(`{"choices":[{"message":{"role":"assistant","content":"","reasoning_content":"我是测试模型"}}]}`)
	content, _, err := parseChatResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if content != "我是测试模型" {
		t.Fatalf("got %q", content)
	}
}

func TestParseChatResponseContentParts(t *testing.T) {
	raw := []byte(`{"choices":[{"message":{"role":"assistant","content":[{"type":"text","text":"Hello"},{"type":"text","text":" World"}]}}]}`)
	content, _, err := parseChatResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if content != "Hello World" {
		t.Fatalf("got %q", content)
	}
}

func TestParseChatResponseWrappedData(t *testing.T) {
	raw := []byte(`{"data":{"choices":[{"message":{"content":"wrapped"}}]}}`)
	content, _, err := parseChatResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if content != "wrapped" {
		t.Fatalf("got %q", content)
	}
}

func TestChatURLDoesNotDoubleCompletionsPath(t *testing.T) {
	c := NewClient(
		"https://api.example.com/bots/x/v1/chat/completions",
		"",
		"m",
		"",
		`{"chat_path":"/chat/completions"}`,
	)
	got := c.chatURL()
	want := "https://api.example.com/bots/x/v1/chat/completions"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestChatURLAppendsPathToBase(t *testing.T) {
	c := NewClient("https://api.openai.com/v1", "", "m", "", `{"chat_path":"/chat/completions"}`)
	got := c.chatURL()
	want := "https://api.openai.com/v1/chat/completions"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestParseChatResponseDetailNotFound(t *testing.T) {
	_, _, err := parseChatResponse([]byte(`{"detail":"Not Found"}`))
	if err == nil || !strings.Contains(err.Error(), "Not Found") {
		t.Fatalf("got err %v", err)
	}
}
