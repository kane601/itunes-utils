package itunes

import (
	"os"
	"runtime"
)

func BackupPathForiTunes() string {
	if runtime.GOOS == "windows" {
		return os.Getenv("APPDATA") + `\Apple Computer\MobileSync\Backup`
	}
	return os.Getenv("HOME") + "/Library/Application Support/MobileSync/Backup"
}

func BackupPathForiTunesFromStore() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home + `\Apple\MobileSync\Backup`
}
