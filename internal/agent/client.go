package agent

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Config struct {
	ChatPath    string  `json:"chat_path"`
	Temperature float64 `json:"temperature"`
	MaxTokens   int     `json:"max_tokens"`
}

func ParseConfig(raw string) Config {
	cfg := Config{
		ChatPath:    "/chat/completions",
		Temperature: 0.7,
		MaxTokens:   2048,
	}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.ChatPath == "" {
		cfg.ChatPath = "/chat/completions"
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 2048
	}
	return cfg
}

func EncodeConfig(cfg Config) (string, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ChatRequest struct {
	Messages []ChatMessage `json:"messages"`
}

type chatPayload struct {
	Model       string        `json:"model"`
	Messages    []ChatMessage `json:"messages"`
	Temperature float64       `json:"temperature,omitempty"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
	Stream      bool          `json:"stream"`
}

type messageBody struct {
	Role             string          `json:"role"`
	Content          json.RawMessage `json:"content"`
	ReasoningContent string          `json:"reasoning_content"`
}

type chatChoice struct {
	Message messageBody `json:"message"`
	Delta   messageBody `json:"delta"`
	Text    string      `json:"text"`
}

type chatResponse struct {
	Choices []chatChoice `json:"choices"`
	Model   string       `json:"model"`
	// 部分网关 / 兼容层包装
	Data     json.RawMessage `json:"data"`
	Output   json.RawMessage `json:"output"`
	Result   string          `json:"result"`
	Response string          `json:"response"` // Ollama 等
	Message  *messageBody    `json:"message"`  // 少数直接返回 message
	Detail   json.RawMessage `json:"detail"`   // FastAPI 风格错误
	Error    *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type streamChunk struct {
	Choices []chatChoice `json:"choices"`
	Model   string       `json:"model"`
	Error   *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type Client struct {
	BaseURL      string
	APIKey       string
	Model        string
	SystemPrompt string
	Config       Config
	HTTP         *http.Client
}

func NewClient(baseURL, apiKey, model, systemPrompt, configJSON string) *Client {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return &Client{
		BaseURL:      baseURL,
		APIKey:       apiKey,
		Model:        model,
		SystemPrompt: systemPrompt,
		Config:       ParseConfig(configJSON),
		HTTP:         &http.Client{Timeout: 120 * time.Second},
	}
}

func (c *Client) endpoint(path string) string {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		return path
	}
	baseLower := strings.ToLower(base)

	// Base URL 已是完整对话接口时，不再追加 chat_path
	if strings.HasSuffix(baseLower, "/chat/completions") ||
		strings.HasSuffix(baseLower, "/v1/chat/completions") ||
		strings.Contains(baseLower, "/chat/completions?") {
		return base
	}

	if path == "" {
		path = "/chat/completions"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// 避免 /v1 + /v1/chat/completions
	if strings.HasSuffix(baseLower, "/v1") && strings.HasPrefix(strings.ToLower(path), "/v1/") {
		path = path[3:]
	}
	return base + path
}

func (c *Client) chatURL() string {
	return c.endpoint(c.Config.ChatPath)
}

func (c *Client) prepareMessages(messages []ChatMessage) ([]ChatMessage, error) {
	if c.BaseURL == "" {
		return nil, errors.New("未配置 API 地址")
	}
	if c.Model == "" {
		return nil, errors.New("未配置模型")
	}
	msgs := make([]ChatMessage, 0, len(messages)+1)
	if sp := strings.TrimSpace(c.SystemPrompt); sp != "" {
		msgs = append(msgs, ChatMessage{Role: "system", Content: sp})
	}
	msgs = append(msgs, messages...)
	return msgs, nil
}

func contentFromRaw(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				b.WriteString(p.Text)
			}
		}
		return strings.TrimSpace(b.String())
	}
	return ""
}

func textFromMessage(m messageBody) string {
	if t := contentFromRaw(m.Content); t != "" {
		return t
	}
	return strings.TrimSpace(m.ReasoningContent)
}

func textFromChoice(ch chatChoice) string {
	if t := textFromMessage(ch.Message); t != "" {
		return t
	}
	if t := textFromMessage(ch.Delta); t != "" {
		return t
	}
	return strings.TrimSpace(ch.Text)
}

func parseChatResponse(data []byte) (content, model string, err error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return "", "", errors.New("上游返回空响应")
	}

	var out chatResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return "", "", fmt.Errorf("解析响应失败: %w；正文: %s", err, truncate(string(data), 240))
	}
	if out.Error != nil && out.Error.Message != "" {
		return "", "", errors.New(out.Error.Message)
	}
	if detail := detailMessage(out.Detail); detail != "" {
		return "", "", errors.New(detail)
	}

	content, model = extractChatFields(out)
	if content != "" {
		return content, model, nil
	}

	// 兼容 data / output 再包一层
	for _, wrap := range []json.RawMessage{out.Data, out.Output} {
		if len(wrap) == 0 {
			continue
		}
		var inner chatResponse
		if json.Unmarshal(wrap, &inner) != nil {
			continue
		}
		if inner.Error != nil && inner.Error.Message != "" {
			return "", "", errors.New(inner.Error.Message)
		}
		c2, m2 := extractChatFields(inner)
		if c2 != "" {
			if m2 == "" {
				m2 = model
			}
			return c2, m2, nil
		}
	}

	return "", "", fmt.Errorf("上游未返回有效内容；响应: %s", truncate(string(data), 280))
}

func extractChatFields(out chatResponse) (content, model string) {
	model = strings.TrimSpace(out.Model)
	if len(out.Choices) > 0 {
		content = textFromChoice(out.Choices[0])
	}
	if content == "" && out.Message != nil {
		content = textFromMessage(*out.Message)
	}
	if content == "" {
		content = strings.TrimSpace(out.Result)
	}
	if content == "" {
		content = strings.TrimSpace(out.Response)
	}
	return content, model
}

func (c *Client) Chat(messages []ChatMessage) (string, string, error) {
	msgs, err := c.prepareMessages(messages)
	if err != nil {
		return "", "", err
	}
	body, err := json.Marshal(chatPayload{
		Model:       c.Model,
		Messages:    msgs,
		Temperature: c.Config.Temperature,
		MaxTokens:   c.Config.MaxTokens,
		Stream:      false,
	})
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequest(http.MethodPost, c.chatURL(), bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return "", "", err
	}
	if res.StatusCode >= 400 {
		return "", "", formatUpstreamHTTPError(res.StatusCode, data, c.chatURL())
	}
	content, model, err := parseChatResponse(data)
	if err != nil {
		return "", "", err
	}
	if model == "" {
		model = c.Model
	}
	return content, model, nil
}

func (c *Client) ChatStream(messages []ChatMessage, onToken func(string) error) (full string, model string, err error) {
	msgs, err := c.prepareMessages(messages)
	if err != nil {
		return "", "", err
	}
	body, err := json.Marshal(chatPayload{
		Model:       c.Model,
		Messages:    msgs,
		Temperature: c.Config.Temperature,
		MaxTokens:   c.Config.MaxTokens,
		Stream:      true,
	})
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequest(http.MethodPost, c.chatURL(), bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	streamClient := &http.Client{Timeout: 0}
	res, err := streamClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()
	if res.StatusCode >= 400 {
		data, _ := io.ReadAll(res.Body)
		return "", "", formatUpstreamHTTPError(res.StatusCode, data, c.chatURL())
	}

	ct := strings.ToLower(res.Header.Get("Content-Type"))
	// 上游忽略 stream=true，直接返回 JSON
	if strings.Contains(ct, "application/json") && !strings.Contains(ct, "event-stream") {
		data, err := io.ReadAll(res.Body)
		if err != nil {
			return "", "", err
		}
		content, m, err := parseChatResponse(data)
		if err != nil {
			return "", "", err
		}
		if m == "" {
			m = c.Model
		}
		if onToken != nil && content != "" {
			_ = onToken(content)
		}
		return content, m, nil
	}

	var sb strings.Builder
	model = c.Model
	var rawBuf strings.Builder
	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		rawBuf.WriteString(line)
		rawBuf.WriteByte('\n')

		payload := line
		if strings.HasPrefix(line, "data:") {
			payload = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		} else if !strings.HasPrefix(line, "{") {
			continue
		}
		if payload == "[DONE]" {
			break
		}
		var chunk streamChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			continue
		}
		if chunk.Error != nil && chunk.Error.Message != "" {
			return "", "", errors.New(chunk.Error.Message)
		}
		if chunk.Model != "" {
			model = chunk.Model
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		delta := textFromMessage(chunk.Choices[0].Delta)
		if delta == "" {
			delta = textFromChoice(chunk.Choices[0])
		}
		if delta == "" {
			continue
		}
		sb.WriteString(delta)
		if onToken != nil {
			if err := onToken(delta); err != nil {
				return sb.String(), model, err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return sb.String(), model, err
	}
	full = strings.TrimSpace(sb.String())
	if full == "" {
		// 整包 JSON 落在非 SSE 行里
		if content, m, err := parseChatResponse([]byte(rawBuf.String())); err == nil && content != "" {
			if m != "" {
				model = m
			}
			if onToken != nil {
				_ = onToken(content)
			}
			return content, model, nil
		}
		return "", model, fmt.Errorf("上游未返回有效内容；响应: %s", truncate(rawBuf.String(), 280))
	}
	return full, model, nil
}

func (c *Client) Test() error {
	if c.BaseURL == "" {
		return errors.New("未配置 API 地址")
	}
	req, err := http.NewRequest(http.MethodGet, c.endpoint("/models"), nil)
	if err != nil {
		return err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		_, _, err := c.Chat([]ChatMessage{{Role: "user", Content: "ping"}})
		return err
	}
	if res.StatusCode >= 400 {
		data, _ := io.ReadAll(res.Body)
		return fmt.Errorf("连接失败 %d: %s", res.StatusCode, truncate(string(data), 200))
	}
	return nil
}

type visionContentPart struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	ImageURL *struct {
		URL string `json:"url"`
	} `json:"image_url,omitempty"`
}

type visionMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type visionPayload struct {
	Model     string          `json:"model"`
	Messages  []visionMessage `json:"messages"`
	MaxTokens int             `json:"max_tokens,omitempty"`
}

// ExtractTextFromImage uses a vision-capable model to OCR image bytes.
func (c *Client) ExtractTextFromImage(data []byte, mimeType string) (string, error) {
	if mimeType == "" {
		mimeType = "image/png"
	}
	b64 := base64.StdEncoding.EncodeToString(data)
	parts := []visionContentPart{
		{Type: "text", Text: "请提取图片中的所有可见文字，按阅读顺序输出，不要添加解释。"},
		{Type: "image_url", ImageURL: &struct {
			URL string `json:"url"`
		}{URL: "data:" + mimeType + ";base64," + b64}},
	}
	rawParts, _ := json.Marshal(parts)
	body, err := json.Marshal(visionPayload{
		Model: c.Model,
		Messages: []visionMessage{
			{Role: "user", Content: rawParts},
		},
		MaxTokens: 2048,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, c.chatURL(), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	respData, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}
	if res.StatusCode >= 400 {
		return "", formatUpstreamHTTPError(res.StatusCode, respData, c.chatURL())
	}
	text, _, err := parseChatResponse(respData)
	if err != nil {
		return "", err
	}
	if text == "" {
		return "", errors.New("图片中未识别到文字")
	}
	return text, nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func detailMessage(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		if strings.EqualFold(s, "Not Found") {
			return "上游接口不存在 (Not Found)，请检查 API Base URL 是否已包含 /chat/completions，或对话路径是否重复拼接"
		}
		return s
	}
	return truncate(string(raw), 200)
}

func formatUpstreamHTTPError(status int, data []byte, url string) error {
	body := truncate(string(data), 240)
	var parsed struct {
		Detail json.RawMessage `json:"detail"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &parsed)
	msg := ""
	if parsed.Error != nil {
		msg = strings.TrimSpace(parsed.Error.Message)
	}
	if msg == "" {
		msg = detailMessage(parsed.Detail)
	}
	if msg == "" {
		msg = body
	}
	if status == http.StatusNotFound || strings.Contains(strings.ToLower(msg), "not found") {
		return fmt.Errorf("上游接口不存在 (%d)，请求 URL: %s；%s", status, url, msg)
	}
	return fmt.Errorf("上游返回 %d（%s）: %s", status, url, msg)
}
