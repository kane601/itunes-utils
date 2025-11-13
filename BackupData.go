package itunes

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	. "github.com/kane601/itunes-utils/crypt"

	fileutils "github.com/kane601/go-tools/file"
	. "github.com/kane601/go-tools/log"
	. "github.com/kane601/go-tools/process"
	. "github.com/kane601/go-tools/utils"
)

type BackupInfo struct {
	UDID           string    `plist:"Unique Identifier"`
	DeviceName     string    `plist:"Device Name"`
	ProductType    string    `plist:"Product Type"`
	ProductVersion string    `plist:"Product Version"`
	BackupDate     time.Time `plist:"Last Backup Date"`
	SerialNumber   string    `plist:"Serial Number"`
	IsEncrypted    bool      `plist:"IsEncrypted"`
}

type TableFiles struct {
	fileID       string
	domain       string
	relativePath string
	flags        int
	file         []byte
}

type BackupData struct {
	backupDir string
}

func NewBackupData(backupDir string) *BackupData {
	return &BackupData{backupDir}
}

func (b *BackupData) IsValid() bool {
	filePath := filepath.Join(b.backupDir, "Status.plist")
	statusStruct := &struct {
		SnapshotState string `plist:"SnapshotState"`
	}{}
	DecodeFile4plist(filePath, statusStruct)
	LogDebugln("StatusStruct:", *statusStruct)
	return statusStruct.SnapshotState == "finished"
}

func (b *BackupData) ReadBackupInfoFromPlist() *BackupInfo {
	filePath := filepath.Join(b.backupDir, "Info.plist")
	info := &BackupInfo{}
	DecodeFile4plist(filePath, info)
	LogDebugln("BackupInfo:", *info)
	if info.BackupDate.IsZero() {
		LogErrorln("Plist:", filePath, "is invalid backup info, skip it")
		return nil
	}
	info.IsEncrypted = b.ReadEncryptStateFromPlist()
	return info
}

func (b *BackupData) ReadEncryptStateFromPlist() bool {
	//IsEncrypted is in Manifest.plist
	filePath := filepath.Join(b.backupDir, "Manifest.plist")
	manifestStruct := &struct {
		IsEncrypted bool `plist:"IsEncrypted"`
	}{false}
	DecodeFile4plist(filePath, manifestStruct)
	LogDebugln("ManifestStruct:", *manifestStruct)
	return manifestStruct.IsEncrypted
}

func (b *BackupData) ReadBackupSize() int64 {
	return b.ReadBackupSizeAutoRefresh(0)
}

func (b *BackupData) ReadBackupSizeAutoRefresh(backupTime int64) int64 {
	type BackupInfoExt struct {
		Size *int64 `json:"backup_size"`
		Date int64  `json:"backup_date"`
	}
	var info BackupInfoExt
	//read info file first
	fileName := filepath.Join(b.backupDir, "backupinfo.json")
	file, err := os.ReadFile(fileName)
	if err == nil {
		err = json.Unmarshal(file, &info)
		if err == nil {
			if info.Size != nil && info.Date >= backupTime {
				return *info.Size
			}
			err = errors.New("json key(backup_size) not found")
		}
		LogErrorln("json.Unmarshal fail, err:", err)
	}

	//calc size and then write to file
	LogDebugln("File:", fileName, " read data fail, error:", err)
	LogDebugln("Init size data to file:", fileName)
	var fileSize int64
	fileSize, err = fileutils.DirSize(b.backupDir)
	if err != nil {
		return 0
	}
	data, _ := json.Marshal(BackupInfoExt{&fileSize, backupTime})
	err = os.WriteFile(fileName, data, 0644)
	if err != nil {
		LogErrorln("write info file fail, err:", err)
	}
	return fileSize
}

func (self *BackupData) AddWalForFiles(files []string) bool {
	db, err := sql.Open("sqlite3", self.MainFilePath("Manifest.db"))
	if err != nil {
		LogErrorln("sql.Open", err)
		return false
	}
	defer db.Close()

	for _, fileID := range files {
		if !self.AddWalFile(db, fileID) {
			return false
		}
	}
	return true
}
func (self *BackupData) AddWalFile(db *sql.DB, fileID string) bool {
	var data TableFiles
	row := db.QueryRow("SELECT fileID,domain,relativePath,flags,file FROM Files WHERE fileID=?", fileID)
	err := row.Scan(&data.fileID, &data.domain, &data.relativePath, &data.flags, &data.file)
	if err != nil {
		LogErrorln("Query,", err)
		return false
	}
	var count int
	err = db.QueryRow("SELECT count(*) FROM Files WHERE domain=? AND relativePath=?", data.domain, data.relativePath+"-wal").Scan(&count)
	if err != nil {
		LogErrorln("Check wal,shm file exists fail, error:", err)
	}
	if count > 0 {
		LogDebugln("wal file exists and continue, fileID:", fileID)
		return true
	}

	//generate wal,shm file
	filePath := self.SubFilePath(fileID)
	fileDB, err := sql.Open("sqlite3", filePath)
	if err != nil {
		LogErrorln("Open sqlite db file fail, error:", err)
		return false
	}
	defer fileDB.Close()
	_, err = fileDB.Exec("UPDATE sqlite_master SET name='' WHERE name=''")
	if err != nil {
		reg := regexp.MustCompile(`table .*? may not be modified`)
		errMsg := err.Error()
		LogDebugln("sql error msg:", errMsg)
		if !reg.Match([]byte(errMsg)) {
			LogErrorln("Check sqlite db exists fail, error:", err)
			return false
		}
	}

	insertWalDB := func(data *TableFiles, ext string, inodeAdd int64) {
		var wal TableFiles
		wal.domain = data.domain
		wal.relativePath = data.relativePath + ext
		wal.flags = data.flags
		wal.fileID = /*data.fileID + ext */ GenFileID(wal.domain, wal.relativePath)
		walFilePath := self.SubFilePath(wal.fileID)

		LogDebugln("Copy file:", filePath+ext, "to", walFilePath)
		_, err := CopyFile(walFilePath, filePath+ext)
		if err != nil {
			LogErrorln(ext, "copy wal file fail, error:", err)
			return
		}

		fileBlob := NewFileBlob(walFilePath, data.file)
		dict := fileBlob.TransBlobAsStruct().Objects()[1].(map[string]interface{})
		dict["InodeNumber"] = ToInt64(dict["InodeNumber"]) + inodeAdd
		fileBlob.TransBlobAsStruct().Objects()[2] = wal.relativePath
		wal.file = fileBlob.RefreshBlob()
		db.Exec("INSERT INTO Files VALUES(?,?,?,?,?)", wal.fileID, wal.domain, wal.relativePath, wal.flags, wal.file)
	}
	insertWalDB(&data, "-wal", 1)
	insertWalDB(&data, "-shm", 2) //param 3 must diffrent for the same db, or it will not be sent to device

	return true
}

func (self *BackupData) CreateDirectory(domain string, relativePath string) {
	// fileID := GenFileID(domain, relativePath)
}
func (self *BackupData) CreateEmptySQLiteFile(domain string, relativePath string, initSqls []string) bool {
	fileID := GenFileID(domain, relativePath)
	filePath := self.SubFilePath(fileID)
	os.MkdirAll(path.Dir(filePath), 0755)
	db, err := sql.Open("sqlite3", filePath)
	if err != nil {
		LogErrorln("sql.Open", err)
		return false
	}
	defer db.Close()
	for _, sql := range initSqls {
		db.Exec(sql)
	}
	return true
}
func (self *BackupData) CreateEmptyPlist(domain string, relativePath string) {
	fileID := GenFileID(domain, relativePath)
	filePath := self.SubFilePath(fileID)
	data := EncodeData4plist(make(map[string]interface{}))
	os.MkdirAll(path.Dir(filePath), 0755)
	err := os.WriteFile(filePath, data, 0644)
	if err != nil {
		LogErrorln("Create empty plist fail, error:", err)
	}
}

func (self *BackupData) CreateInfoPlist(udid string) bool {
	idevice := NewIDevice(udid)
	if idevice == nil {
		LogErrorln("get device context fail, udid:", udid)
		return false
	}
	info, err := idevice.DeviceInfo()
	if err != nil {
		LogErrorln("get device info fail, error:", err)
		return false
	}
	LogDebugln("ios device info:", info)
	root := make(map[string]interface{})
	root["Unique Identifier"] = udid
	root["Target Type"] = "Device"
	root["iTunes Version"] = "10.5.2"
	root["Serial Number"] = info.SerialNumber
	// root["GUID"] =
	root["Build Version"] = info.BuildVersion
	root["Product Version"] = info.ProductVersion
	root["Target Identifier"] = udid
	root["Device Name"] = info.DeviceName
	root["Display Name"] = info.DeviceName
	root["Last Backup Date"] = time.Now()
	root["Product Type"] = info.ProductType

	data := EncodeData4plist(root)
	filePath := self.MainFilePath("Info.plist")
	err = os.WriteFile(filePath, data, 0644)
	if err != nil {
		LogErrorln("Create info plist fail, error:", err)
		return false
	}
	return true
}

func (self *BackupData) CreateStatusPlist() {
	root := make(map[string]interface{})
	root["UUID"] = "00000000-0000-0000-0000-000000000000"
	root["Version"] = "3.2"
	root["BackupState"] = "new"
	root["Date"] = time.Now()
	root["Age"] = 23
	root["IsFullBackup"] = false
	root["SnapshotState"] = "finished"

	data := EncodeData4plist(root)
	filePath := self.MainFilePath("Status.plist")
	err := os.WriteFile(filePath, data, 0644)
	if err != nil {
		LogErrorln("Create status plist fail, error:", err)
	}
}
func (self *BackupData) CreateManifestPlist(udid string, keybag []byte) bool {
	idevice := NewIDevice(udid)
	if idevice == nil {
		LogErrorln("get device context fail, udid:", udid)
		return false
	}
	info, err := idevice.DeviceInfo()
	if err != nil {
		LogErrorln("get device info fail, error:", err)
		return false
	}

	root := make(map[string]interface{})
	root["IsEncrypted"] = false
	root["Version"] = "10.0"
	root["Date"] = time.Now()
	root["SystemDomainsVersion"] = "24.0"
	root["WasPasscodeSet"] = true
	root["Lockdown"] = map[string]interface{}{
		"com.apple.MobileDeviceCrashCopy": map[string]interface{}{},
		"com.apple.TerminalFlashr":        map[string]interface{}{},
		"com.apple.Accessibility": map[string]int{
			"MonoAudioEnabledByiTunes":            0,
			"VoiceOverTouchEnabledByiTunes":       0,
			"SpeakAutoCorrectionsEnabledByiTunes": 0,
			"InvertDisplayEnabledByiTunes":        0,
			"ZoomTouchEnabledByiTunes":            0,
		},
		"com.apple.mobile.data_sync": map[string]interface{}{
			"Notes": map[string]interface{}{
				"AccountNames": []string{},
				"Sources":      []string{},
			},
			"Calendars": map[string]interface{}{
				"AccountNames": []string{},
				"Sources":      []string{},
			},
		},
		"ProductVersion":                      info.ProductVersion,
		"ProductType":                         info.ProductType,
		"BuildVersion":                        info.BuildVersion,
		"com.apple.mobile.iTunes.accessories": map[string]interface{}{},
		"com.apple.mobile.wireless_lockdown":  map[string]interface{}{},
		"UniqueDeviceID":                      udid,
		"SerialNumber":                        info.SerialNumber,
		"DeviceName":                          info.DeviceName,
	}
	root["Applications"] = map[string]interface{}{}
	root["BackupKeyBag"] = keybag

	data := EncodeData4plist(root)
	filePath := self.MainFilePath("Manifest.plist")
	err = os.WriteFile(filePath, data, 0644)
	if err != nil {
		LogErrorln("Create Manifest plist fail, error:", err)
		return false
	}
	return true
}

func (self *BackupData) CreateIndexForManifest() bool {
	db, err := sql.Open("sqlite3", self.MainFilePath("Manifest.db"))
	if err != nil {
		LogErrorln("sql.Open", err)
		return false
	}
	defer db.Close()

	lockFilePath := self.MainFilePath("index.lock")
	if runtime.GOOS == "windows" {
		lockFilePath = "iTunesDBIndex.lock"
	}
	lock, err := NewProcessLock(lockFilePath)
	if err != nil {
		LogErrorln("Create index lock fail, error:", err)
	} else {
		defer lock.Release()
		defer lock.UnLock()
		lock.Lock()
	}

	var num int
	row := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE tbl_name='Files' AND name='FilesViewIdx' AND type='index'")
	if err = row.Scan(&num); err == nil && num > 0 {
		LogInfoln("manifest index exist. ignore")
		return true
	}
	_, err = db.Exec("CREATE INDEX IF NOT EXISTS FilesViewIdx ON Files (domain, flags, relativePath)")
	if err != nil {
		LogInfoln("Create manifest index fail, error:", err)
	} else {
		LogInfoln("Create manifest index ok")
	}

	return true
}

func (self *BackupData) MainFilePath(mainFile string) string {
	return filepath.Join(self.backupDir, mainFile)
}

func (self *BackupData) SubFilePath(fileID string) string {
	return filepath.Join(self.backupDir, fileID[0:2], fileID)
}
