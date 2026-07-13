package avatars

import (
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
)

const maxAvatarBytes = 2 << 20 // 2MB

var allowedExt = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".webp": true, ".gif": true, ".svg": true,
}

type Service struct {
	Root string
}

func (s *Service) EnsureDirs() error {
	dirs := []string{
		s.Root,
		filepath.Join(s.Root, "users"),
		filepath.Join(s.Root, "agents"),
		filepath.Join(s.Root, "defaults"),
		filepath.Join(s.Root, "presets"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return s.seedDefaults()
}

func (s *Service) seedDefaults() error {
	files := map[string]string{
		"defaults/user.svg": defaultUserSVG,
		"defaults/agent.svg": defaultAgentSVG,
		"presets/user-01.svg": presetUserSVG("#4f86f7"),
		"presets/user-02.svg": presetUserSVG("#2fb344"),
		"presets/user-03.svg": presetUserSVG("#f59f00"),
		"presets/user-04.svg": presetUserSVG("#d63939"),
		"presets/user-05.svg": presetUserSVG("#ae3ec9"),
		"presets/user-06.svg": presetUserSVG("#0ca678"),
		"presets/agent-01.svg": presetAgentSVG("#4f86f7"),
		"presets/agent-02.svg": presetAgentSVG("#2fb344"),
		"presets/agent-03.svg": presetAgentSVG("#f59f00"),
		"presets/agent-04.svg": presetAgentSVG("#d63939"),
		"presets/agent-05.svg": presetAgentSVG("#ae3ec9"),
		"presets/agent-06.svg": presetAgentSVG("#0ca678"),
	}
	for rel, content := range files {
		p := filepath.Join(s.Root, rel)
		if _, err := os.Stat(p); err == nil {
			continue
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) URL(kind string, id uint) string {
	return fmt.Sprintf("/avatars/%s/%d", kind, id)
}

func (s *Service) DefaultURL(kind string) string {
	if kind == "agents" {
		return "/avatars/defaults/agent.svg"
	}
	return "/avatars/defaults/user.svg"
}

func (s *Service) PresetURL(preset string) string {
	return "/avatars/presets/" + preset
}

func (s *Service) IsPresetURL(url string) bool {
	return strings.HasPrefix(url, "/avatars/presets/")
}

func (s *Service) SaveUpload(kind string, id uint, file multipart.File, header *multipart.FileHeader) (string, error) {
	ext := strings.ToLower(filepath.Ext(header.Filename))
	if !allowedExt[ext] {
		return "", fmt.Errorf("仅支持 jpg、png、webp、gif、svg")
	}
	if header.Size > maxAvatarBytes {
		return "", fmt.Errorf("头像不能超过 2MB")
	}
	s.RemoveCustom(kind, id)
	dir := filepath.Join(s.Root, kind)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, fmt.Sprintf("%d%s", id, ext))
	out, err := os.Create(dest)
	if err != nil {
		return "", err
	}
	defer out.Close()
	if _, err := io.Copy(out, file); err != nil {
		os.Remove(dest)
		return "", err
	}
	return s.fileURL(kind, id, ext), nil
}

func (s *Service) SetPreset(preset string) (string, error) {
	preset = strings.TrimSpace(preset)
	if preset == "" {
		return "", fmt.Errorf("请选择头像")
	}
	if strings.Contains(preset, "/") || strings.Contains(preset, "..") {
		return "", fmt.Errorf("无效的头像选项")
	}
	p := filepath.Join(s.Root, "presets", preset)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("头像选项不存在")
	}
	return s.PresetURL(preset), nil
}

func (s *Service) RemoveCustom(kind string, id uint) {
	dir := filepath.Join(s.Root, kind)
	for _, ext := range []string{".jpg", ".jpeg", ".png", ".webp", ".gif", ".svg"} {
		_ = os.Remove(filepath.Join(dir, fmt.Sprintf("%d%s", id, ext)))
	}
}

func (s *Service) fileURL(kind string, id uint, ext string) string {
	return fmt.Sprintf("/avatars/%s/%d%s", kind, id, ext)
}

const defaultUserSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="32" fill="#e8eef8"/><circle cx="32" cy="24" r="12" fill="#4f86f7"/><path d="M12 54c4-14 16-20 20-20s16 6 20 20" fill="#4f86f7"/></svg>`

const defaultAgentSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="32" fill="#eef0f8"/><rect x="18" y="20" width="28" height="22" rx="6" fill="#6b7fd7"/><circle cx="26" cy="31" r="4" fill="#fff"/><circle cx="38" cy="31" r="4" fill="#fff"/><rect x="24" y="44" width="16" height="4" rx="2" fill="#6b7fd7"/><rect x="28" y="14" width="8" height="6" rx="2" fill="#6b7fd7"/></svg>`

func presetUserSVG(color string) string {
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="32" fill="%s"/><circle cx="32" cy="26" r="11" fill="#fff" opacity=".9"/><path d="M14 52c3-12 14-17 18-17s15 5 18 17" fill="#fff" opacity=".9"/></svg>`, color)
}

func presetAgentSVG(color string) string {
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="32" fill="%s"/><rect x="17" y="22" width="30" height="20" rx="5" fill="#fff" opacity=".92"/><circle cx="26" cy="32" r="3.5" fill="%s"/><circle cx="38" cy="32" r="3.5" fill="%s"/><rect x="27" y="44" width="10" height="3" rx="1.5" fill="#fff" opacity=".92"/></svg>`, color, color, color)
}
