package bootstrap

import (
	"log"
	"os"
	"path/filepath"
	"runtime"
)

func enablePortable() {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("portable: resolve executable: %v", err)
		return
	}
	home := filepath.Dir(exe)
	if err := os.Chdir(home); err != nil {
		log.Printf("portable: chdir %s: %v", home, err)
		return
	}

	for _, dir := range []string{"data", "data/avatars", "data/files"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			log.Printf("portable: mkdir %s: %v", dir, err)
		}
	}

	setDefaultEnv("DATABASE_URL", "file:data/ai_file.db?cache=shared&_fk=1")
	setDefaultEnv("STORAGE_LOCAL_ROOT", "data/files")
	setDefaultEnv("AVATARS_ROOT", "data/avatars")
	setDefaultEnv("HOST", "0.0.0.0")
}

func setDefaultEnv(key, value string) {
	if os.Getenv(key) == "" {
		_ = os.Setenv(key, value)
	}
}

func OpenBrowser(url string) {
	if os.Getenv("NEXTFILE_OPEN_BROWSER") == "0" {
		return
	}
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "windows":
		cmd = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", url}
	case "darwin":
		cmd = "open"
		args = []string{url}
	default:
		cmd = "xdg-open"
		args = []string{url}
	}
	if err := execCommand(cmd, args...); err != nil {
		log.Printf("open browser: %v (visit %s manually)", err, url)
	}
}
