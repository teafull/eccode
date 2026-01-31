package hmac

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
)

// HashType 哈希算法类型
type HashType string

const (
	HashMD5    HashType = "MD5"
	HashSHA1   HashType = "SHA1"
	HashSHA224 HashType = "SHA224"
	HashSHA256 HashType = "SHA256"
	HashSHA384 HashType = "SHA384"
	HashSHA512 HashType = "SHA512"
)

// HMACConfig HMAC 配置
type HMACConfig struct {
	HashType HashType // 哈希算法类型
}

// HMACCipher HMAC 签名工具
type HMACCipher struct {
	key    []byte
	config *HMACConfig
}

// NewHMAC 创建 HMAC 工具实例（默认使用 SHA256）
func NewHMAC() *HMACCipher {
	return &HMACCipher{
		config: &HMACConfig{HashType: HashSHA256},
	}
}

// NewHMACWithHash 创建 HMAC 工具实例并指定哈希算法
func NewHMACWithHash(hashType HashType) *HMACCipher {
	return &HMACCipher{
		config: &HMACConfig{HashType: hashType},
	}
}

// GenerateKey 生成随机密钥
func (h *HMACCipher) GenerateKey(size int) ([]byte, error) {
	if size <= 0 {
		// 根据哈希算法设置默认密钥大小
		switch h.config.HashType {
		case HashMD5, HashSHA1:
			size = 32
		default:
			size = 64
		}
	}

	key := make([]byte, size)
	_, err := rand.Read(key)
	if err != nil {
		return nil, fmt.Errorf("生成密钥失败: %w", err)
	}

	h.key = key
	return key, nil
}

// SetKey 设置密钥
func (h *HMACCipher) SetKey(key []byte) {
	h.key = key
}

// SetKeyFromString 从字符串设置密钥
func (h *HMACCipher) SetKeyFromString(key string) {
	h.key = []byte(key)
}

// GetKey 获取密钥
func (h *HMACCipher) GetKey() []byte {
	return h.key
}

// getHash 获取对应的哈希函数
func (h *HMACCipher) getHash() func() hash.Hash {
	switch h.config.HashType {
	case HashMD5:
		return md5.New
	case HashSHA1:
		return sha1.New
	case HashSHA224:
		return sha256.New224
	case HashSHA256:
		return sha256.New
	case HashSHA384:
		return sha512.New384
	case HashSHA512:
		return sha512.New
	default:
		return sha256.New
	}
}

// Compute 计算 HMAC 签名
func (h *HMACCipher) Compute(data string) ([]byte, error) {
	if len(h.key) == 0 {
		return nil, fmt.Errorf("密钥未设置，请先调用 SetKey() 或 GenerateKey()")
	}

	mac := hmac.New(h.getHash(), h.key)
	mac.Write([]byte(data))
	return mac.Sum(nil), nil
}

// ComputeHex 计算 HMAC 签名并返回十六进制字符串
func (h *HMACCipher) ComputeHex(data string) (string, error) {
	signature, err := h.Compute(data)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(signature), nil
}

// ComputeBase64 计算 HMAC 签名并返回 Base64 字符串
func (h *HMACCipher) ComputeBase64(data string) (string, error) {
	signature, err := h.Compute(data)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// Verify 验证 HMAC 签名
func (h *HMACCipher) Verify(data string, signature []byte) bool {
	expected, err := h.Compute(data)
	if err != nil {
		return false
	}
	return hmac.Equal(signature, expected)
}

// VerifyHex 验证 HMAC 签名（十六进制格式）
func (h *HMACCipher) VerifyHex(data, signature string) bool {
	expected, err := h.ComputeHex(data)
	if err != nil {
		return false
	}
	return signature == expected
}

// VerifyBase64 验证 HMAC 签名（Base64 格式）
func (h *HMACCipher) VerifyBase64(data, signature string) bool {
	expected, err := h.ComputeBase64(data)
	if err != nil {
		return false
	}
	return signature == expected
}

// HashMD5 HMAC-MD5
func (h *HMACCipher) HashMD5(data string) ([]byte, error) {
	h.config.HashType = HashMD5
	return h.Compute(data)
}

// HashMD5Hex HMAC-MD5 十六进制
func (h *HMACCipher) HashMD5Hex(data string) (string, error) {
	h.config.HashType = HashMD5
	return h.ComputeHex(data)
}

// HashSHA1 HMAC-SHA1
func (h *HMACCipher) HashSHA1(data string) ([]byte, error) {
	h.config.HashType = HashSHA1
	return h.Compute(data)
}

// HashSHA1Hex HMAC-SHA1 十六进制
func (h *HMACCipher) HashSHA1Hex(data string) (string, error) {
	h.config.HashType = HashSHA1
	return h.ComputeHex(data)
}

// HashSHA256 HMAC-SHA256
func (h *HMACCipher) HashSHA256(data string) ([]byte, error) {
	h.config.HashType = HashSHA256
	return h.Compute(data)
}

// HashSHA256Hex HMAC-SHA256 十六进制
func (h *HMACCipher) HashSHA256Hex(data string) (string, error) {
	h.config.HashType = HashSHA256
	return h.ComputeHex(data)
}

// HashSHA384 HMAC-SHA384
func (h *HMACCipher) HashSHA384(data string) ([]byte, error) {
	h.config.HashType = HashSHA384
	return h.Compute(data)
}

// HashSHA384Hex HMAC-SHA384 十六进制
func (h *HMACCipher) HashSHA384Hex(data string) (string, error) {
	h.config.HashType = HashSHA384
	return h.ComputeHex(data)
}

// HashSHA512 HMAC-SHA512
func (h *HMACCipher) HashSHA512(data string) ([]byte, error) {
	h.config.HashType = HashSHA512
	return h.Compute(data)
}

// HashSHA512Hex HMAC-SHA512 十六进制
func (h *HMACCipher) HashSHA512Hex(data string) (string, error) {
	h.config.HashType = HashSHA512
	return h.ComputeHex(data)
}

// SetHashType 设置哈希算法类型
func (h *HMACCipher) SetHashType(hashType HashType) {
	h.config.HashType = hashType
}

// GetHashType 获取当前哈希算法类型
func (h *HMACCipher) GetHashType() HashType {
	return h.config.HashType
}

// ComputeAll 计算所有支持的哈希算法的签名
func (h *HMACCipher) ComputeAll(data string) (map[HashType]string, error) {
	result := make(map[HashType]string)

	originalHashType := h.config.HashType

	hashTypes := []HashType{
		HashMD5, HashSHA1, HashSHA224,
		HashSHA256, HashSHA384, HashSHA512,
	}

	for _, hashType := range hashTypes {
		h.config.HashType = hashType
		signature, err := h.ComputeHex(data)
		if err != nil {
			h.config.HashType = originalHashType
			return nil, err
		}
		result[hashType] = signature
	}

	h.config.HashType = originalHashType
	return result, nil
}
