package hash

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
)

// HashType 哈希算法类型
type HashType string

const (
	HashMD5        HashType = "MD5"
	HashSHA1       HashType = "SHA1"
	HashSHA224     HashType = "SHA224"
	HashSHA256     HashType = "SHA256"
	HashSHA384     HashType = "SHA384"
	HashSHA512     HashType = "SHA512"
	HashSHA512_224 HashType = "SHA512_224"
	HashSHA512_256 HashType = "SHA512_256"
)

// Hasher 哈希工具
type Hasher struct {
	hashType HashType
}

// NewHasher 创建哈希工具实例
func NewHasher(hashType HashType) *Hasher {
	return &Hasher{
		hashType: hashType,
	}
}

// getHash 获取对应的哈希函数
func (h *Hasher) getHash() hash.Hash {
	switch h.hashType {
	case HashMD5:
		return md5.New()
	case HashSHA1:
		return sha1.New()
	case HashSHA224:
		return sha256.New224()
	case HashSHA256:
		return sha256.New()
	case HashSHA384:
		return sha512.New384()
	case HashSHA512:
		return sha512.New()
	case HashSHA512_224:
		return sha512.New512_224()
	case HashSHA512_256:
		return sha512.New512_256()
	default:
		return sha256.New()
	}
}

// Hash 计算哈希值
func (h *Hasher) Hash(data []byte) ([]byte, error) {
	hasher := h.getHash()
	hasher.Write(data)
	return hasher.Sum(nil), nil
}

// HashString 计算字符串的哈希值
func (h *Hasher) HashString(data string) ([]byte, error) {
	return h.Hash([]byte(data))
}

// HashHex 计算哈希值并返回十六进制字符串
func (h *Hasher) HashHex(data []byte) (string, error) {
	hashBytes, err := h.Hash(data)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hashBytes), nil
}

// HashStringHex 计算字符串的哈希值并返回十六进制字符串
func (h *Hasher) HashStringHex(data string) (string, error) {
	hashBytes, err := h.HashString(data)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hashBytes), nil
}

// HashBase64 计算哈希值并返回 Base64 字符串
func (h *Hasher) HashBase64(data []byte) (string, error) {
	hashBytes, err := h.Hash(data)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hashBytes), nil
}

// HashStringBase64 计算字符串的哈希值并返回 Base64 字符串
func (h *Hasher) HashStringBase64(data string) (string, error) {
	hashBytes, err := h.HashString(data)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hashBytes), nil
}

// HashFile 计算文件的哈希值
func (h *Hasher) HashFile(filePath string) ([]byte, error) {
	return h.hashFromFile(filePath, false)
}

// HashFileHex 计算文件的哈希值并返回十六进制字符串
func (h *Hasher) HashFileHex(filePath string) (string, error) {
	hashBytes, err := h.hashFromFile(filePath, false)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hashBytes), nil
}

// HashFileBase64 计算文件的哈希值并返回 Base64 字符串
func (h *Hasher) HashFileBase64(filePath string) (string, error) {
	hashBytes, err := h.hashFromFile(filePath, false)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hashBytes), nil
}

// hashFromFile 从文件计算哈希值
func (h *Hasher) hashFromFile(filePath string, returnHex bool) ([]byte, error) {
	hasher := h.getHash()
	defer hasher.Reset()

	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("打开文件失败: %w", err)
	}
	defer file.Close()

	buf := make([]byte, 4096)
	for {
		n, err := file.Read(buf)
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("读取文件失败: %w", err)
		}
		if n == 0 {
			break
		}
		hasher.Write(buf[:n])
	}

	return hasher.Sum(nil), nil
}

// HashIncremental 增量哈希计算
type HashIncremental struct {
	hasher hash.Hash
}

// NewHashIncremental 创建增量哈希实例
func (h *Hasher) NewHashIncremental() *HashIncremental {
	return &HashIncremental{
		hasher: h.getHash(),
	}
}

// Write 写入数据到增量哈希
func (hi *HashIncremental) Write(data []byte) (int, error) {
	return hi.hasher.Write(data)
}

// Sum 计算并返回当前哈希值
func (hi *HashIncremental) Sum() []byte {
	return hi.hasher.Sum(nil)
}

// SumHex 计算并返回当前哈希值（十六进制字符串）
func (hi *HashIncremental) SumHex() string {
	return hex.EncodeToString(hi.hasher.Sum(nil))
}

// SumBase64 计算并返回当前哈希值（Base64 字符串）
func (hi *HashIncremental) SumBase64() string {
	return base64.StdEncoding.EncodeToString(hi.hasher.Sum(nil))
}

// Reset 重置哈希状态
func (hi *HashIncremental) Reset() {
	hi.hasher.Reset()
}

// MD5 计算 MD5 哈希
func MD5(data string) string {
	hasher := md5.New()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// MD5Base64 计算 MD5 哈希（Base64）
func MD5Base64(data string) string {
	hasher := md5.New()
	hasher.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

// SHA1 计算 SHA1 哈希
func SHA1(data string) string {
	hasher := sha1.New()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// SHA1Base64 计算 SHA1 哈希（Base64）
func SHA1Base64(data string) string {
	hasher := sha1.New()
	hasher.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

// SHA224 计算 SHA224 哈希
func SHA224(data string) string {
	hasher := sha256.New224()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// SHA224Base64 计算 SHA224 哈希（Base64）
func SHA224Base64(data string) string {
	hasher := sha256.New224()
	hasher.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

// SHA256 计算 SHA256 哈希
func SHA256(data string) string {
	hasher := sha256.New()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// SHA256Base64 计算 SHA256 哈希（Base64）
func SHA256Base64(data string) string {
	hasher := sha256.New()
	hasher.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

// SHA384 计算 SHA384 哈希
func SHA384(data string) string {
	hasher := sha512.New384()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// SHA384Base64 计算 SHA384 哈希（Base64）
func SHA384Base64(data string) string {
	hasher := sha512.New384()
	hasher.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

// SHA512 计算 SHA512 哈希
func SHA512(data string) string {
	hasher := sha512.New()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// SHA512Base64 计算 SHA512 哈希（Base64）
func SHA512Base64(data string) string {
	hasher := sha512.New()
	hasher.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

// SHA512_224 计算 SHA512/224 哈希
func SHA512_224(data string) string {
	hasher := sha512.New512_224()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// SHA512_256 计算 SHA512/256 哈希
func SHA512_256(data string) string {
	hasher := sha512.New512_256()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// GetHashSize 获取哈希值长度（字节）
func (h *Hasher) GetHashSize() int {
	switch h.hashType {
	case HashMD5:
		return 16
	case HashSHA1:
		return 20
	case HashSHA224:
		return 28
	case HashSHA256:
		return 32
	case HashSHA384:
		return 48
	case HashSHA512:
		return 64
	case HashSHA512_224:
		return 28
	case HashSHA512_256:
		return 32
	default:
		return 32
	}
}

// SetHashType 设置哈希算法类型
func (h *Hasher) SetHashType(hashType HashType) {
	h.hashType = hashType
}

// GetHashType 获取当前哈希算法类型
func (h *Hasher) GetHashType() HashType {
	return h.hashType
}

// HashAll 计算所有支持的哈希算法的哈希值
func HashAll(data string) map[HashType]string {
	result := make(map[HashType]string)

	result[HashMD5] = MD5(data)
	result[HashSHA1] = SHA1(data)
	result[HashSHA224] = SHA224(data)
	result[HashSHA256] = SHA256(data)
	result[HashSHA384] = SHA384(data)
	result[HashSHA512] = SHA512(data)
	result[HashSHA512_224] = SHA512_224(data)
	result[HashSHA512_256] = SHA512_256(data)

	return result
}

// HashAllBase64 计算所有支持的哈希算法的哈希值（Base64）
func HashAllBase64(data string) map[HashType]string {
	result := make(map[HashType]string)

	result[HashMD5] = MD5Base64(data)
	result[HashSHA1] = SHA1Base64(data)
	result[HashSHA224] = SHA224Base64(data)
	result[HashSHA256] = SHA256Base64(data)
	result[HashSHA384] = SHA384Base64(data)
	result[HashSHA512] = SHA512Base64(data)
	result[HashSHA512_224] = SHA224Base64(data)
	result[HashSHA512_256] = SHA256Base64(data)

	return result
}
