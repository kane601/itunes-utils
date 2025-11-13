package crypt

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
)

func GenFileID(domain string, relativePath string) string {
	var buffer bytes.Buffer
	buffer.WriteString(domain)
	buffer.WriteString("-")
	buffer.WriteString(relativePath)
	hash := sha1.Sum(buffer.Bytes())
	return hex.EncodeToString(hash[:])
}
