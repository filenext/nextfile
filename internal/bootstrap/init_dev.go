//go:build !release

package bootstrap

import "os"

func Init() {
	if os.Getenv("NEXTFILE_PORTABLE") == "1" {
		enablePortable()
	}
}
