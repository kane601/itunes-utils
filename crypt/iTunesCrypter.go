package crypt

import (
	"crypto/aes"
	"crypto/cipher"

	. "github.com/kane601/go-tools/log"
)

type FileCrypter struct {
	block cipher.Block
}

func NewFileCrypter(key []byte) (*FileCrypter, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		LogErrorln("New aes block fail, error:", err)
		return nil, err
	}
	LogDebugln("Key len:", len(key), "Block size:", block.BlockSize())
	return &FileCrypter{block}, nil
}

func (self *FileCrypter) Encrypt(src []byte) []byte {
	block := self.NewEncrypter()
	return block.CryptBlock(src, true)
}

func (self *FileCrypter) Decrypt(src []byte) []byte {
	block := self.NewDecrypter()
	return block.CryptBlock(src, true)
}

func (self *FileCrypter) NewEncrypter() *AESCBCBlockMode {
	ZERO_IV := make([]byte, self.block.BlockSize())
	blockMode := cipher.NewCBCEncrypter(self.block, ZERO_IV)
	return &AESCBCBlockMode{blockMode, true}
}

func (self *FileCrypter) NewDecrypter() *AESCBCBlockMode {
	ZERO_IV := make([]byte, self.block.BlockSize())
	blockMode := cipher.NewCBCDecrypter(self.block, ZERO_IV)
	return &AESCBCBlockMode{blockMode, false}
}

func (self *FileCrypter) GCMEncrypt(src []byte, additional []byte) []byte {
	gcm, err := cipher.NewGCM(self.block)
	if err != nil {
		LogErrorln("New gcm fail, error:", err)
		return nil
	}
	nonce := make([]byte, gcm.NonceSize())
	return gcm.Seal(nil, nonce, src, additional)
}

func (self *FileCrypter) GCMDecrypt(src []byte, additional []byte) []byte {
	gcm, err := cipher.NewGCM(self.block)
	if err != nil {
		LogErrorln("New gcm fail, error:", err)
		return nil
	}
	nonce := make([]byte, gcm.NonceSize())
	plain, err := gcm.Open(nil, nonce, src, additional)
	if err != nil {
		LogErrorln("Decrypt gcm fail, error:", err)
		return nil
	}
	return plain
}

type PasswordDataCrypter struct {
	key []byte
}

func (self *PasswordDataCrypter) GCMEncrypt(src []byte, additional []byte) []byte {
	mac := make([]byte, 16)
	plain := src
	cipherText := make([]byte, len(plain), len(plain)+16)
	nonce := make([]byte, 12)
	ahead, err := NewAES_256_GCM(self.key)
	if err != nil {
		LogErrorln("init gcm fail, error:", err)
		return nil
	}
	if !ahead.EncryptThenMac(mac, cipherText, additional, plain, nonce) {
		LogErrorln("Encrypt gcm fail")
		return nil
	}
	cipherText = append(cipherText, mac...)
	return cipherText
}

func (self *PasswordDataCrypter) GCMDecrypt(src []byte, additional []byte) []byte {
	cipherText := src[:len(src)-16]
	tag := src[len(src)-16:]
	plain := make([]byte, len(cipherText)) //same len, or it will be wrong
	nonce := make([]byte, 12)
	ahead, err := NewAES_256_GCM(self.key)
	if err != nil {
		LogErrorln("init gcm fail, error:", err)
		return nil
	}
	if !ahead.AuthenticateThenDecrypt(tag, plain, additional, cipherText, nonce) {
		LogErrorln("Decrypt gcm fail")
		return nil
	}
	return plain
}

type AESCBCBlockMode struct {
	block   cipher.BlockMode
	encrypt bool
}

func (self *AESCBCBlockMode) CryptBlock(data []byte, isTail bool) []byte {
	if self.encrypt {
		LogDebugln("Encrypting... Data len:", len(data))
	} else {
		LogDebugln("Decrypting... Data len:", len(data))
	}

	if self.encrypt && isTail {
		data = self.padding(data)
	}

	dst := data
	self.block.CryptBlocks(dst, data)

	if !self.encrypt && isTail {
		dst = self.unpadding(dst)
	}
	return dst
}

// 填充数据
func (self *AESCBCBlockMode) padding(src []byte) []byte {
	blockSize := self.block.BlockSize()
	padNum := blockSize - len(src)%blockSize
	pad := make([]byte, blockSize)
	pad[blockSize-1] = byte(padNum)
	// pad := bytes.Repeat([]byte{byte(padNum)}, padNum)
	LogDebugln("pad num:", padNum)
	return append(src, pad...)
}

// 去掉填充数据
func (self *AESCBCBlockMode) unpadding(src []byte) []byte {
	n := len(src)
	unPadNum := int(src[n-1])
	LogDebugln("pad num:", unPadNum)
	if unPadNum > self.block.BlockSize() {
		// panic("pad num too larger than block size")
		return src
	}
	return src[:n-unPadNum]
}
