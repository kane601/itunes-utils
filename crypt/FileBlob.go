package crypt

import (
	"os"
	"path/filepath"

	. "github.com/kane601/go-tools/log"
	. "github.com/kane601/go-tools/utils"
)

type BlobStruct struct {
	objects []interface{}
}

func (blob *BlobStruct) Info() map[string]interface{} {
	return blob.objects[1].(map[string]interface{})
}
func (blob *BlobStruct) Objects() []interface{} {
	return blob.objects
}

type FileBlob struct {
	filePath string
	data     map[string]interface{}
}

func NewFileBlob(filePath string, blobData []byte) *FileBlob {
	var root = make(map[string]interface{}, 5)
	if !DecodeData4plist(blobData, root) {
		fileID := filepath.Base(filePath)
		LogErrorln("File:", fileID, "parse plist fail")
		return nil
	}
	return &FileBlob{filePath, root}
}

func (blob *FileBlob) TransBlobAsStruct() *BlobStruct {
	objects, ok := blob.data["$objects"]
	if !ok {
		LogErrorln("blob invalid, $objects not found, fileID:", filepath.Base(blob.filePath))
		return nil
	}
	LogDebugln("Blob objects:\n  ", objects)
	return &BlobStruct{objects.([]interface{})}
}

func (blob *FileBlob) RefreshBlob() []byte {
	blobStruct := blob.TransBlobAsStruct()
	if blobStruct == nil {
		return nil
	}
	info := blobStruct.Info()

	//update file blob info
	fileInfo, err := os.Stat(blob.filePath)
	if err != nil {
		LogErrorln(blob.filePath, "-> file stat fail, error:", err)
		return nil
	}
	LogDebugln("new file size:", fileInfo.Size())
	info["Size"] = fileInfo.Size()
	if di, ok := info["Digest"]; ok {
		digestData := blobStruct.objects[ToInt64(di)]
		switch digestData.(type) {
		case []byte:
			copy(digestData.([]byte), CalcDigest(blob.filePath))
		case map[string]interface{}:
			keyDic := digestData.(map[string]interface{})
			keyDic["NS.data"] = CalcDigest(blob.filePath)
		default:
			panic("Digest data type not handle")
		}
	}
	LogDebugln("Refershed file:", filepath.Base(blob.filePath), " blob:", blob)
	return blob.MarshalData()
}

func (blob *FileBlob) MarshalData() []byte {
	return EncodeData4plist(blob.data)
}
