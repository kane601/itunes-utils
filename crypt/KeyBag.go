package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"

	mapset "github.com/deckarep/golang-set/v2"
	. "github.com/kane601/go-tools/log"
	"golang.org/x/crypto/pbkdf2"
)

const SYS_KEYBAG = 0
const BACKUP_KEYBAG = 1
const ESCROW_KEYBAG = 2
const OTA_KEYBAG = 3

const WRAP_DEVICE = 1
const WRAP_PASSCODE = 2

const WRAP_RESULT = 0xa6a6a6a6a6a6a6a6

var CLASSKEY_TAGS = mapset.NewThreadUnsafeSet[string]("CLAS", "WRAP", "WPKY", "KTYP", "PBKY") //#UUID
var KEYBAG_TYPES = []string{"System", "Backup", "Escrow", "OTA (icloud)"}
var KEY_TYPES = []string{"AES", "Curve25519"}
var PROTECTION_CLASSES = map[int]string{
	1: "NSFileProtectionComplete",
	2: "NSFileProtectionCompleteUnlessOpen",
	3: "NSFileProtectionCompleteUntilFirstUserAuthentication",
	4: "NSFileProtectionNone",
	5: "NSFileProtectionRecovery?",

	6:  "kSecAttrAccessibleWhenUnlocked",
	7:  "kSecAttrAccessibleAfterFirstUnlock",
	8:  "kSecAttrAccessibleAlways",
	9:  "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
	10: "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
	11: "kSecAttrAccessibleAlwaysThisDeviceOnly",
}

const kDecodeKeyBag = "VkVSUwAAAAQAAAAFVFlQRQAAAAQAAAABVVVJRAAAABDks4w/Hu1LF6WmOLHhcdCySE1DSwAAACgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAV1JBUAAAAAQAAAAAU0FMVAAAABSQIAMDgjh7nKOJsDQ5g/DlKO2EwUlURVIAAAAEAAAnEFVVSUQAAAAQcXwPoNS2RCqqsGWAbLObs0NMQVMAAAAEAAAAC1dSQVAAAAAEAAAAA0tUWVAAAAAEAAAAAFdQS1kAAAAo8CwbwQSEWWg09pSn3bmbldJfodVaznCrWCEorg+wJuoYwMRbj+dQAlVVSUQAAAAQVCePBH5AShCyUQ3GUFLCCUNMQVMAAAAEAAAACldSQVAAAAAEAAAAA0tUWVAAAAAEAAAAAFdQS1kAAAAoABfMeM7qfYOe/0oGL1dhjwXMLcpt3E/MCHkWOBMBMj7BSgLyCNPfGlVVSUQAAAAQFG1nmyXdQSOUzrmqhUobjENMQVMAAAAEAAAACVdSQVAAAAAEAAAAA0tUWVAAAAAEAAAAAFdQS1kAAAAoSgHyjpdtDL25yp0yC1mwbFBu4olxou6wSkNINPBg9erq+eFQ8nwq21VVSUQAAAAQ4EIyvJE6Tb6iINTfAqcDGUNMQVMAAAAEAAAACFdSQVAAAAAEAAAAA0tUWVAAAAAEAAAAAFdQS1kAAAAoVHpiSLzTQl/Iq8qIlySBzfWNziBddNnsJTJcBARBwDuwnLa3PTG/AFVVSUQAAAAQDq0rZJPZTpmBoLo7qULWZ0NMQVMAAAAEAAAAB1dSQVAAAAAEAAAAA0tUWVAAAAAEAAAAAFdQS1kAAAAoPtY/FC6pm32lncmlr9TtcqZZfmby4ya++zfcOgFOJPpgf0wDLhdxUVVVSUQAAAAQ2TrsurPhQIOkCP2boBsWrkNMQVMAAAAEAAAABldSQVAAAAAEAAAAA0tUWVAAAAAEAAAAAFdQS1kAAAAoru+GdYkUUFstuy2ro6em5uIEb80zXcO5h0R7tGKKVh8CRMuD3HCTBlVVSUQAAAAQEFmkad0mQvaNbZbTKUNDa0NMQVMAAAAEAAAABVdSQVAAAAAEAAAAA0tUWVAAAAAEAAAAAFdQS1kAAAAoTQLFIL9xb2ZjeOnCO57X7nIKZzGYoCNo8iufIAkzcMUNHBaYhwfXSlVVSUQAAAAQyPYRQsS4S2miZVWZJL+ifENMQVMAAAAEAAAABFdSQVAAAAAEAAAAAktUWVAAAAAEAAAAAFdQS1kAAAAo9H+7lsVAIwL4A4vJaWvQOsmQ/ey0VJYn0uCpuoJE7asJDSMSOT92HVVVSUQAAAAQjpsSHWqCTLWzVKhM7T22W0NMQVMAAAAEAAAAA1dSQVAAAAAEAAAAAktUWVAAAAAEAAAAAFdQS1kAAAAo7KyDUykvwhQr3ZNcXM3pMgAm0WTkX1c6yoRERRkxlGzegWUTuIV2vlVVSUQAAAAQafJoZflmQBikPeVudRHvXUNMQVMAAAAEAAAAAldSQVAAAAAEAAAAAktUWVAAAAAEAAAAAFdQS1kAAAAocZUzKtbP2W0LPBxg0cYZMkl277z6oeCSJDZQZWYX9C5ldak9l7PoPVVVSUQAAAAQTT0hO1gqSzW61/6B0fJl0ENMQVMAAAAEAAAAAVdSQVAAAAAEAAAAAktUWVAAAAAEAAAAAFdQS1kAAAAozNA7Yze3iUZT1L9nDbQUB5VOfmAm9s+HacA+ASaJwQ1sis11qSVjrg=="

type KeyBag struct {
	ktype     int
	uuid      []byte
	wrap      int
	deviceKey string
	attrs     map[string][]byte
	classKeys map[int]map[string]interface{}
	//KeyBagKeys = None //#DATASIGN blob
	decodeBuffer bytes.Buffer
}

func NewKeyBag(data []byte) *KeyBag {
	keyBag := new(KeyBag)
	keyBag.attrs = make(map[string][]byte)
	keyBag.classKeys = make(map[int]map[string]interface{})
	keyBag.decodeBuffer.Grow(len(data)) //pre alloc memery

	saveCurClassKey := func(classKey map[string]interface{}) {
		class_id := classKey["CLAS"].(int)
		keyBag.classKeys[class_id] = classKey
		LogDebugln("Save class:", class_id, " with keys:", classKey)
	}

	var currentClassKey map[string]interface{}
	reader := bytes.NewReader(data)
	tag := make([]byte, 4)
	var length uint32
	for reader.Len() >= 8 {
		n, err := reader.Read(tag)
		//LogDebugln(n, "bytes Read as tag:", string(tag))
		if err != nil {
			LogErrorln("Read tag fail, error:", err)
			break
		}
		err = binary.Read(reader, binary.BigEndian, &length)
		if err != nil {
			LogErrorln("Read length fail, error:", err)
			break
		}
		data := make([]byte, length)
		n, err = reader.Read(data)
		if err != nil || n != int(length) {
			LogErrorln("Read data fail, length:", n, ",need:", length, ",error:", err)
			break
		}
		var dataReal interface{} = data
		tagStr := string(tag)
		if length == 4 {
			dataReal = int(binary.BigEndian.Uint32(data))
		}
		LogDebugln(tagStr, length, dataReal)
		switch tagStr {
		case "TYPE":
			keyBag.ktype = dataReal.(int)
			if keyBag.ktype > 3 {
				LogDebugln("FAIL: keybag type > 3 :", keyBag.ktype)
			}
		case "UUID":
			if len(keyBag.uuid) == 0 {
				keyBag.uuid = data
				LogDebugln("KeyBag UUID:", hex.EncodeToString(data))
			} else {
				if currentClassKey != nil {
					saveCurClassKey(currentClassKey)
				}
				currentClassKey = map[string]interface{}{"UUID": data}
			}
		case "WRAP":
			if currentClassKey == nil {
				keyBag.wrap = dataReal.(int)
				LogDebugln("first save wrap:", keyBag.wrap)
				break
			}
			fallthrough
		default:
			if CLASSKEY_TAGS.Contains(tagStr) {
				if currentClassKey != nil {
					currentClassKey[tagStr] = dataReal
				}
			} else {
				keyBag.attrs[tagStr] = data
			}
		}

		//write data to decode buffer
		if tagStr != "DPWT" && tagStr != "DPIC" && tagStr != "DPSL" {
			keyBag.decodeBuffer.Write(tag)
			binary.Write(&keyBag.decodeBuffer, binary.BigEndian, length)
			// if tagStr == "SALT" {
			// 	LogDebugln("salt:", base64.StdEncoding.EncodeToString(data))
			// 	data, _ = base64.StdEncoding.DecodeString("kCADA4I4e5yjibA0OYPw5SjthME=")
			// }
			keyBag.decodeBuffer.Write(data)
		}
	}
	if len(currentClassKey) > 0 {
		saveCurClassKey(currentClassKey)
	}
	LogDebugln("classKeys:", keyBag.classKeys)

	return keyBag
}

func (kb *KeyBag) UnlockWithPasscode(passcode []byte, passcode_key []byte) bool {
	LogDebugln("UnlockWithPasscode:", string(passcode))
	if passcode_key == nil {
		salt := kb.attrs["DPSL"]
		DPIC, ok := kb.attrs["DPIC"]
		if !ok {
			//DPIC key not found, backup not encrypted
			if len(passcode) == 0 {
				return true
			}
			return false
		}
		iter := binary.BigEndian.Uint32(DPIC)
		LogDebugln(string(passcode), "DPSL:", base64.StdEncoding.EncodeToString(salt), "DPIC:", iter)
		passcode1 := pbkdf2.Key(passcode, salt, int(iter), 32, sha256.New)
		salt = kb.attrs["SALT"]
		iter = binary.BigEndian.Uint32(kb.attrs["ITER"])
		LogDebugln(base64.StdEncoding.EncodeToString(passcode1), "SALT:", base64.StdEncoding.EncodeToString(salt), "ITER:", iter)
		passcode_key = pbkdf2.Key(passcode1, salt, int(iter), 32, sha1.New)
	}
	LogDebugln("== (base64)Passcode key\n", base64.StdEncoding.EncodeToString(passcode_key))
	//var sortKeys []int
	//for key := range kb.classKeys {
	//	sortKeys = append(sortKeys, key)
	//}
	//sort.Ints(sortKeys)
	//for _,key := range sortKeys {
	//	classKey := kb.classKeys[key]
	for _, classKey := range kb.classKeys {
		LogDebugln("classKey:", classKey)
		wpkyi, ok := classKey["WPKY"]
		if !ok {
			continue
		}
		wpky := wpkyi.([]byte)
		if wrap, ok := classKey["WRAP"]; ok {
			var wrapn uint32 = uint32(wrap.(int))
			LogDebugln("WRAP value:", wrapn, "WPKY:", base64.StdEncoding.EncodeToString(wpky))
			if wrapn&WRAP_PASSCODE != 0 {
				key := AESUnwrap(passcode_key, wpky)
				if len(key) == 0 {
					return false
				}
				//save KEY for class
				classKey["KEY"] = key
				LogDebugln("add KEY:", key)
			}
		}
	}
	return true
}

func (kb *KeyBag) unwrapKeyForClass(protection_class int, persistent_key []byte) []byte {
	if len(persistent_key) != 0x28 {
		LogErrorln("unwrapKeyForClass", protection_class, "fail, key len wrong, len:", len(persistent_key))
		return nil
	}
	ck := kb.classKeys[protection_class]["KEY"].([]byte)
	if ck == nil {
		LogErrorln("unwrapKeyForClass", protection_class, "fail, class key not found, class info:", kb.classKeys[protection_class])
		return nil
	}
	return AESUnwrap(ck, persistent_key)
}

func (kb *KeyBag) DecryptManifest(dbData []byte, manifestKey []byte) []byte {
	manifestClass := binary.LittleEndian.Uint32(manifestKey)

	return kb.DecryptData(dbData, int(manifestClass), manifestKey[4:])
}

func (kb *KeyBag) EncryptManifest(dbData []byte, manifestKey []byte) []byte {
	manifestClass := binary.LittleEndian.Uint32(manifestKey)

	return kb.EncryptData(dbData, int(manifestClass), manifestKey[4:])
}

func (kb *KeyBag) DecryptData(data []byte, class int, classKey []byte) []byte {
	crypter, err := kb.CreateCrypter(class, classKey)
	if err != nil {
		return nil
	}
	return crypter.Decrypt(data)
}

func (kb *KeyBag) EncryptData(data []byte, class int, classKey []byte) []byte {
	crypter, err := kb.CreateCrypter(class, classKey)
	if err != nil {
		return nil
	}
	return crypter.Encrypt(data)
}

func (kb *KeyBag) DecodeBytes() []byte {
	decode, _ := base64.StdEncoding.DecodeString(kDecodeKeyBag)
	copy(decode[32:48], kb.uuid)
	return decode
	// return kb.decodeBuffer.Bytes()
}

func (kb *KeyBag) CreateCrypter(class int, classKey []byte) (*FileCrypter, error) {
	key := kb.unwrapKeyForClass(class, classKey)
	if key == nil {
		return nil, errors.New("unwrap class key fail")
	}
	LogDebugln("AES key:", key)

	crypter, err := NewFileCrypter(key)
	if err != nil {
		return nil, err
	}
	return crypter, nil
}

func (kb *KeyBag) CreatePwdCrypter(class int, classKey []byte) (*PasswordDataCrypter, error) {
	key := kb.unwrapKeyForClass(class, classKey)
	if key == nil {
		return nil, errors.New("unwrap class key fail")
	}
	LogDebugln("AES key:", key)

	return &PasswordDataCrypter{key}, nil
}

func AESUnwrap(passcode_key []byte, wrapped []byte) []byte {
	var C []uint64
	var R []uint64
	var A uint64
	reader := bytes.NewReader(wrapped)
	for reader.Len() >= 8 {
		var c uint64
		err := binary.Read(reader, binary.BigEndian, &c)
		if err != nil {
			LogErrorln("parse wrapped data fail, error:", err)
			break
		}
		C = append(C, c)
	}
	if len(C) == 0 {
		return nil
	}
	n := len(C)
	LogDebugln("AESUnwrap C len:", n)
	A = C[0]
	R = C //make([]uint64, n)
	//copy(R, C)
	R[0] = 0

	toDec := make([]byte, 16)
	decoded := make([]byte, 16)
	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 1; i-- {
			//LogDebugln("AESUnwrap before cipher A:", A, "R[",i,"]:", R[i])
			binary.BigEndian.PutUint64(toDec, A^uint64((n-1)*j+i))
			binary.BigEndian.PutUint64(toDec[8:], R[i])
			//LogDebugln("todec:", base64.StdEncoding.EncodeToString(toDec))

			ac, err := aes.NewCipher(passcode_key)
			if err != nil {
				LogErrorln(len(passcode_key), "lens let AESUnwrap fail, error:", err)
				return nil
			}
			ac.Decrypt(decoded, toDec)
			//LogDebugln("todec:", base64.StdEncoding.EncodeToString(toDec), " decoded:", base64.StdEncoding.EncodeToString(decoded))

			A = binary.BigEndian.Uint64(decoded)
			R[i] = binary.BigEndian.Uint64(decoded[8:])
		}
	}

	if A != WRAP_RESULT {
		LogDebugln("AESUnwrap A:", A)
		return nil
	}
	//res := make([]byte, unsafe.Sizeof(R))
	writer := new(bytes.Buffer)
	for _, v := range R[1:] {
		_ = binary.Write(writer, binary.BigEndian, v)
	}
	return writer.Bytes()
}

func CalcFileDigest(data []byte) []byte {
	digest := sha1.Sum(data)
	return digest[:]
}

func CalcFileDigestFromReader(reader io.Reader) ([]byte, error) {
	h := sha1.New()
	_, err := io.Copy(h, reader)
	if err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
