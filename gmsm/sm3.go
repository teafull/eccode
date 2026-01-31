package gmsm

import (
	"encoding/base64"
	"encoding/hex"
	"hash"

	"github.com/tjfoc/gmsm/sm3"
)

// SM3Cipher SM3 哈希工具
type SM3Cipher struct {
	hasher hash.Hash
}

// NewSM3 创建 SM3 哈希实例
func NewSM3() *SM3Cipher {
	return &SM3Cipher{
		hasher: sm3.New(),
	}
}

// Hash 计算 SM3 哈希值
func (s *SM3Cipher) Hash(data []byte) ([]byte, error) {
	hasher := sm3.New()
	hasher.Write(data)
	return hasher.Sum(nil), nil
}

// HashString 计算字符串的 SM3 哈希值
func (s *SM3Cipher) HashString(data string) ([]byte, error) {
	return s.Hash([]byte(data))
}

// HashHex 计算哈希值并返回十六进制字符串
func (s *SM3Cipher) HashHex(data []byte) (string, error) {
	hashBytes, err := s.Hash(data)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hashBytes), nil
}

// HashStringHex 计算字符串的哈希值并返回十六进制字符串
func (s *SM3Cipher) HashStringHex(data string) (string, error) {
	hashBytes, err := s.HashString(data)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hashBytes), nil
}

// HashBase64 计算哈希值并返回 Base64 字符串
func (s *SM3Cipher) HashBase64(data []byte) (string, error) {
	hashBytes, err := s.Hash(data)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hashBytes), nil
}

// HashStringBase64 计算字符串的哈希值并返回 Base64 字符串
func (s *SM3Cipher) HashStringBase64(data string) (string, error) {
	hashBytes, err := s.HashString(data)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hashBytes), nil
}

// HashIncremental 增量哈希计算
type SM3Incremental struct {
	hasher hash.Hash
}

// NewSM3Incremental 创建增量 SM3 哈希实例
func (s *SM3Cipher) NewIncremental() *SM3Incremental {
	return &SM3Incremental{
		hasher: sm3.New(),
	}
}

// Write 写入数据到增量哈希
func (si *SM3Incremental) Write(data []byte) (int, error) {
	return si.hasher.Write(data)
}

// Sum 计算并返回当前哈希值
func (si *SM3Incremental) Sum() []byte {
	return si.hasher.Sum(nil)
}

// SumHex 计算并返回当前哈希值（十六进制字符串）
func (si *SM3Incremental) SumHex() string {
	return hex.EncodeToString(si.hasher.Sum(nil))
}

// SumBase64 计算并返回当前哈希值（Base64 字符串）
func (si *SM3Incremental) SumBase64() string {
	return base64.StdEncoding.EncodeToString(si.hasher.Sum(nil))
}

// Reset 重置哈希状态
func (si *SM3Incremental) Reset() {
	si.hasher.Reset()
}

// SM3 计算 SM3 哈希（简化函数）
func SM3(data string) []byte {
	hasher := sm3.New()
	hasher.Write([]byte(data))
	return hasher.Sum(nil)
}

// SM3Hex 计算 SM3 哈希（十六进制字符串）
func SM3Hex(data string) string {
	hasher := sm3.New()
	hasher.Write([]byte(data))
	return hex.EncodeToString(hasher.Sum(nil))
}

// SM3Base64 计算 SM3 哈希（Base64 字符串）
func SM3Base64(data string) string {
	hasher := sm3.New()
	hasher.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

// GetHashSize 获取 SM3 哈希值长度
func (s *SM3Cipher) GetHashSize() int {
	return 32 // SM3 输出 256 位 = 32 字节
}
