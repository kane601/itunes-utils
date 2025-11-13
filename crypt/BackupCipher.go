package crypt

import (
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	. "github.com/kane601/go-tools/log"
	. "github.com/kane601/go-tools/utils"
	_ "github.com/mattn/go-sqlite3"
)

const kReadFileBlockSize = 1024 * 1024

type HandleDBItem func(db *sql.DB, fileID string, fileBlobData []byte) bool

type KeyInfo struct {
	BackupKeyBag []byte `plist:"BackupKeyBag"`
	IsEncrypted  bool   `plist:"IsEncrypted"`
	ManifestKey  []byte `plist:"ManifestKey"`
}

type BackupCipher struct {
	backupDir string
	DecodeDir string
	info      *KeyInfo
	kb        *KeyBag
}

func NewBackupCipher(backupDir string) *BackupCipher {
	info := &KeyInfo{}
	if !DecodeFile4plist(filepath.Join(backupDir, "Manifest.plist"), info) {
		LogErrorln("Backup Manifest invalid, path:", backupDir)
		return nil
	}
	LogDebugln("KeyInfo(base64):", base64.StdEncoding.EncodeToString(info.BackupKeyBag), info.IsEncrypted)
	return &BackupCipher{
		backupDir: backupDir,
		DecodeDir: backupDir,
		info:      info,
	}
}

func (b *BackupCipher) InitWithPassword(password string) bool {
	kb := NewKeyBag(b.info.BackupKeyBag)
	LogInfoln("verify password ...")
	if !kb.UnlockWithPasscode([]byte(password), nil) {
		LogErrorln("unlock result: false")
		return false
	}
	LogInfoln("unlock result: true")
	b.kb = kb
	return true
}

func (b *BackupCipher) DecodeManifestDBAs(targetPath string) bool {
	if b.kb == nil {
		// if !b.info.IsEncrypted {
		// 	return true
		// }
		return false
	}
	manifestDB := filepath.Join(b.backupDir, "Manifest.db")
	encrypted_db, err := ioutil.ReadFile(manifestDB)
	if err != nil {
		LogErrorln("Manifest db:", manifestDB, " read data fail, error:", err)
		return false
	}
	if targetPath == "" {
		targetPath = filepath.Join(b.DecodeDir, "Manifest.db")
	}

	decrypt_db := b.kb.DecryptManifest(encrypted_db, b.info.ManifestKey)
	if decrypt_db == nil {
		LogErrorln("File:", manifestDB, "decode fail")
		return false
	}
	LogDebugln("write to file:", targetPath)
	ioutil.WriteFile(targetPath, decrypt_db, 0644)

	var unecryptionPlist string
	if b.backupDir == b.DecodeDir {
		unecryptionPlist = filepath.Join(b.backupDir, "Manifest.decode.plist")
	} else {
		unecryptionPlist = filepath.Join(b.DecodeDir, "Manifest.plist")
	}
	b.DecodeManifestPlistAs(unecryptionPlist)

	return true
}

func (b *BackupCipher) EncodeManifestDBFrom(sourcePath string) bool {
	if b.kb == nil {
		// if !b.info.IsEncrypted {
		// 	return true
		// }
		return false
	}
	manifestDB := filepath.Join(b.backupDir, "Manifest.db")
	if sourcePath == "" {
		sourcePath = manifestDB
	}
	decrypt_db, err := ioutil.ReadFile(sourcePath)
	if err != nil {
		LogErrorln("Manifest db:", sourcePath, " read data fail, error:", err)
		return false
	}

	encrypted_db := b.kb.EncryptManifest(decrypt_db, b.info.ManifestKey)
	if encrypted_db == nil {
		LogErrorln("File:", sourcePath, "decode fail")
		return false
	}
	LogDebugln("write to file:", manifestDB)
	ioutil.WriteFile(manifestDB, encrypted_db, 0644)
	return true
}

func (b *BackupCipher) DecodeItems(fileIDs []string, lazy bool, refreshBlob bool) bool {
	LogDebugln("DecodeItems Len:", len(fileIDs), ", fileIDs:", fileIDs)
	handler := func(db *sql.DB, fileID string, fileBlobData []byte) bool {
		if !b.DecodeFile(fileID, &fileBlobData, refreshBlob) && !lazy {
			return false
		}
		if len(fileBlobData) > 0 {
			db.Exec("UPDATE Files SET file=? WHERE fileID=?", fileBlobData, fileID)
		}
		return true
	}
	return b.WalkItemsInDB(fileIDs, handler)
}
func (b *BackupCipher) RefreshItemsBlob(fileIDs []string) bool {
	LogDebugln("RefreshItemsBlob Len:", len(fileIDs), ", fileIDs:", fileIDs)
	handler := func(db *sql.DB, fileID string, fileBlobData []byte) bool {
		filePath := filepath.Join(b.backupDir, fileID[0:2], fileID)
		fileBlob := NewFileBlob(filePath, fileBlobData)
		fileBlobData = fileBlob.RefreshBlob()
		if len(fileBlobData) > 0 {
			db.Exec("UPDATE Files SET file=? WHERE fileID=?", fileBlobData, fileID)
		}
		return true
	}
	return b.WalkItemsInDB(fileIDs, handler)
}

func (b *BackupCipher) WalkItemsInDB(fileIDs []string, handler HandleDBItem) bool {
	LogDebugln("WalkItemsInDB Len:", len(fileIDs), ", fileIDs:", fileIDs)
	db, err := sql.Open("sqlite3", filepath.Join(b.DecodeDir, "Manifest.db"))
	if err != nil {
		LogErrorln("sql.Open", err)
		return false
	}
	defer db.Close()

	var rows *sql.Rows
	if len(fileIDs) == 0 {
		rows, err = db.Query("SELECT fileID,file FROM Files WHERE flags=1")
	} else {
		rows, err = db.Query(fmt.Sprintf("SELECT fileID,file FROM Files WHERE flags=1 AND fileID in('%s')", strings.Join(fileIDs, "','")))
	}
	if err != nil {
		LogErrorln("Query,", err)
		return false
	}
	defer rows.Close()

	var count int
	var walked int
	if len(fileIDs) == 0 {
		db.QueryRow("SELECT count(*) FROM Files WHERE flags=1").Scan(&count)
	} else {
		db.QueryRow(fmt.Sprintf("SELECT count(*) FROM Files WHERE flags=1 AND fileID in('%s')", strings.Join(fileIDs, "','"))).Scan(&count)
	}
	LogInfoln("files num:", count)

	type item struct {
		id   string
		blob []byte
	}
	threadPoolNum := runtime.NumCPU() * 2
	c := make(chan item, threadPoolNum*2)
	errCh := make(chan bool, threadPoolNum)
	var wg sync.WaitGroup
	for i := 0; i < threadPoolNum; i++ {
		wg.Add(1)
		go func(in <-chan item) {
			for v := range in {
				if !handler(db, v.id, v.blob) {
					errCh <- true
					break
				}
			}
			wg.Done()
		}(c)
	}
	for rows.Next() {
		var fileID string
		var fileBlobData []byte
		err := rows.Scan(&fileID, &fileBlobData)
		if err != nil {
			LogErrorln("Scan,", err)
			return false
		}
		LogDebugln("scan data, fileID:", fileID)
	NEXT:
		for {
			select {
			case <-errCh:
				close(c)
				wg.Wait()
				return false
			case c <- item{fileID, fileBlobData}:
				break NEXT
			default:
				time.Sleep(5 * time.Millisecond)
			}
		}
		// if !handler(db, fileID, fileBlobData) {
		// 	return false
		// }
		walked++
		Output("files walked:", walked, "/", count)
	}
	close(c)
	wg.Wait()
	//refresh wal cache to db
	// db.Exec("PRAGMA wal_checkpoint")
	return true
}

func (b *BackupCipher) DecodeFile(fileID string, fileBlobData *[]byte, refreshBlob bool) bool {
	filePath := filepath.Join(b.backupDir, fileID[0:2], fileID)
	if !IsFileExist(filePath) {
		LogInfoln("file not exist, continue. path:", filePath)
		*fileBlobData = nil
		return true
	}
	fileBlob := NewFileBlob(filePath, *fileBlobData)
	blob := fileBlob.TransBlobAsStruct()
	var class int
	var classKey []byte

	info := blob.Info()
	class = int(ToInt64(info["ProtectionClass"]))
	EncryptionKey := ToInt64(info["EncryptionKey"])
	keyData := blob.Objects()[EncryptionKey]
	switch keyData.(type) {
	case []byte:
		classKey = keyData.([]byte)
	case map[string]interface{}:
		keyDic := keyData.(map[string]interface{})
		classKey = keyDic["NS.data"].([]byte)[4:]
	default:
		panic("encryption key data type not handle")
	}
	LogDebugln("File:", fileID, "ProtectionClass is", class, ", key(base64):", base64.StdEncoding.EncodeToString(classKey))
	crypter, err := b.kb.CreateCrypter(class, classKey)
	if err != nil {
		LogErrorln("Create crypter fail, error:", err)
		return false
	}
	decrypter := crypter.NewDecrypter()

	file, err := os.Open(filePath)
	// file, err := directio.OpenFile(filePath, os.O_RDONLY, 0644)
	if err != nil {
		LogErrorln("File:", filePath, " read data fail, error:", err)
		return false
	}
	defer file.Close()
	fileInfo, _ := file.Stat()

	outFilePath := filepath.Join(b.DecodeDir, fileID[0:2], fileID)
	os.Mkdir(filepath.Join(b.DecodeDir, fileID[0:2]), 0755)
	fileBlob.filePath = outFilePath
	writer, err := os.OpenFile(outFilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	// writer, err := directio.OpenFile(outFilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		LogErrorln("write file fail, err:", err)
		return false
	}
	defer writer.Close()
	needRead := fileInfo.Size()

	RDW := func(data []byte, isTail bool) bool {
		n, err := file.Read(data)
		if err != nil && err != io.EOF {
			LogErrorln("File:", filePath, "read data fail")
			return false
		}
		if n == 0 {
			return true
		}
		needRead -= int64(n)
		decryptedData := decrypter.CryptBlock(data, isTail)
		if decryptedData == nil {
			LogErrorln("File:", filePath, "decode fail")
			return false
		}
		// if len(decryptedData) > 0 && !directio.IsAligned(decryptedData) {
		// 	ab := directio.AlignedBlock(len(decryptedData))
		// 	copy(ab, decryptedData)
		// 	decryptedData = ab
		// }
		writer.Write(decryptedData)
		return true
	}

	if needRead > kReadFileBlockSize {
		data := make([]byte, kReadFileBlockSize)
		// data := directio.AlignedBlock(kReadFileBlockSize)
		for {
			if !RDW(data, false) {
				return false
			}
			if needRead <= kReadFileBlockSize {
				break
			}
		}
	}
	data := make([]byte, needRead)
	// data := directio.AlignedBlock(int(needRead))
	if !RDW(data, true) {
		return false
	}
	LogDebugln("write to file:", outFilePath)

	//update file blob info
	if refreshBlob {
		*fileBlobData = fileBlob.RefreshBlob()
	} else {
		*fileBlobData = nil
	}

	return true
}

func (b *BackupCipher) DecodeManifestPlistAs(tar string) bool {
	manifestPlist := filepath.Join(b.backupDir, "Manifest.plist")
	data, err := ioutil.ReadFile(manifestPlist)
	if err != nil {
		LogErrorln("Manifest plist:", manifestPlist, " read data fail, error:", err)
		return false
	}
	plistStruct := make(map[string]interface{}, 10)
	if !DecodeData4plist(data, plistStruct) {
		LogErrorln("File:", manifestPlist, "parse plist fail")
		return false
	}

	delete(plistStruct, "ManifestKey")
	plistStruct["IsEncrypted"] = false
	plistStruct["BackupKeyBag"] = b.kb.DecodeBytes()
	data = EncodeData4plist(plistStruct)

	ioutil.WriteFile(tar, data, 0644)

	return true
}

func (b *BackupCipher) EncodeGCMData(class int, classKey []byte, data []byte, additional []byte) []byte {
	crypter, err := b.kb.CreateCrypter(class, classKey)
	if err != nil {
		LogErrorln("Create crypter fail, error:", err)
		return nil
	}
	return crypter.GCMEncrypt(data, additional)
}
func (b *BackupCipher) DecodeGCMData(class int, classKey []byte, data []byte, additional []byte) []byte {
	crypter, err := b.kb.CreateCrypter(class, classKey)
	if err != nil {
		LogErrorln("Create crypter fail, error:", err)
		return nil
	}
	return crypter.GCMDecrypt(data, additional)
}

func (b *BackupCipher) EncodePwdData(class int, classKey []byte, data []byte) []byte {
	crypter, err := b.kb.CreatePwdCrypter(class, classKey)
	if err != nil {
		LogErrorln("Create crypter fail, error:", err)
		return nil
	}
	return crypter.GCMEncrypt(data, nil)
}

func (b *BackupCipher) DecodePwdData(class int, classKey []byte, data []byte) []byte {
	crypter, err := b.kb.CreatePwdCrypter(class, classKey)
	if err != nil {
		LogErrorln("Create crypter fail, error:", err)
		return nil
	}
	return crypter.GCMDecrypt(data, nil)
}

func (b *BackupCipher) CreateDecrypter(class int, classKey []byte) (*AESCBCBlockMode, error) {
	crypter, err := b.kb.CreateCrypter(class, classKey)
	if err != nil {
		LogErrorln("Create crypter fail, error:", err)
		return nil, err
	}
	decrypter := crypter.NewDecrypter()
	return decrypter, nil
}

func CalcDigest(filePath string) []byte {
	f, err := os.Open(filePath)
	if err != nil {
		LogErrorln("File:", filePath, " open fail, error:", err)
		return nil
	}
	defer f.Close()

	digest, err := CalcFileDigestFromReader(f)
	if err != nil {
		LogErrorln("File:", filePath, " digest fail, error:", err)
		return nil
	}
	return digest
}
