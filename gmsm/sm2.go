package gmsm

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"

	gmsmSm2 "github.com/tjfoc/gmsm/sm2"
	"github.com/tjfoc/gmsm/x509"
)

// 使用别名来避免与包名冲突
type PrivateKey = gmsmSm2.PrivateKey
type PublicKey = gmsmSm2.PublicKey

// SM2Cipher SM2 加密/签名工具
type SM2Cipher struct {
	privateKey *PrivateKey
	publicKey  *PublicKey
}

// NewSM2 创建 SM2 实例
func NewSM2() *SM2Cipher {
	return &SM2Cipher{}
}

// GenerateKeyPair 生成 SM2 密钥对
func (s *SM2Cipher) GenerateKeyPair() error {
	privateKey, err := gmsmSm2.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("生成 SM2 密钥对失败: %w", err)
	}

	s.privateKey = privateKey
	s.publicKey = &privateKey.PublicKey
	return nil
}

// Encrypt 加密
func (s *SM2Cipher) Encrypt(plaintext string) (string, error) {
	if s.publicKey == nil {
		return "", errors.New("公钥未设置，请先调用 GenerateKeyPair()")
	}

	// SM2 加密（使用 C1C3C2 格式），直接加密明文
	ciphertext, err := gmsmSm2.Encrypt(s.publicKey, []byte(plaintext), rand.Reader, gmsmSm2.C1C3C2)
	if err != nil {
		return "", fmt.Errorf("SM2 加密失败: %w", err)
	}

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt 解密
func (s *SM2Cipher) Decrypt(ciphertext string) (string, error) {
	if s.privateKey == nil {
		return "", errors.New("私钥未设置，请先调用 GenerateKeyPair()")
	}

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	// SM2 解密
	decrypted, err := gmsmSm2.Decrypt(s.privateKey, data, gmsmSm2.C1C3C2)
	if err != nil {
		return "", fmt.Errorf("SM2 解密失败: %w", err)
	}

	// 解密返回的是原始明文（加密前未做哈希处理）
	return string(decrypted), nil
}

// Sign 签名
func (s *SM2Cipher) Sign(message string) (*big.Int, *big.Int, error) {
	if s.privateKey == nil {
		return nil, nil, errors.New("私钥未设置，请先调用 GenerateKeyPair()")
	}

	// 使用 SM2 Sm2Sign 函数（内部使用 SM3）
	r, sig, err := gmsmSm2.Sm2Sign(s.privateKey, []byte(message), nil, rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("SM2 签名失败: %w", err)
	}

	return r, sig, nil
}

// SignHex 签名并返回十六进制字符串
func (s *SM2Cipher) SignHex(message string) (string, string, error) {
	r, sig, err := s.Sign(message)
	if err != nil {
		return "", "", err
	}

	return r.Text(16), sig.Text(16), nil
}

// SignBase64 签名并返回 Base64 字符串
func (s *SM2Cipher) SignBase64(message string) (string, string, error) {
	r, sig, err := s.Sign(message)
	if err != nil {
		return "", "", err
	}

	return base64.StdEncoding.EncodeToString(r.Bytes()), base64.StdEncoding.EncodeToString(sig.Bytes()), nil
}

// Verify 验证签名
func (s *SM2Cipher) Verify(message string, r, sig *big.Int) bool {
	if s.publicKey == nil {
		return false
	}

	// 使用 Sm2Verify 来验证 Sm2Sign 生成的签名
	return gmsmSm2.Sm2Verify(s.publicKey, []byte(message), nil, r, sig)
}

// VerifyHex 验证签名（十六进制格式）
func (s *SM2Cipher) VerifyHex(message, rHex, sigHex string) bool {
	r, success := new(big.Int).SetString(rHex, 16)
	if !success {
		return false
	}

	sig, success := new(big.Int).SetString(sigHex, 16)
	if !success {
		return false
	}

	return s.Verify(message, r, sig)
}

// VerifyBase64 验证签名（Base64 格式）
func (s *SM2Cipher) VerifyBase64(message, rBase64, sigBase64 string) bool {
	rBytes, err := base64.StdEncoding.DecodeString(rBase64)
	if err != nil {
		return false
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sigBase64)
	if err != nil {
		return false
	}

	return s.Verify(message, new(big.Int).SetBytes(rBytes), new(big.Int).SetBytes(sigBytes))
}

// GetPrivateKey 获取私钥
func (s *SM2Cipher) GetPrivateKey() *PrivateKey {
	return s.privateKey
}

// GetPublicKey 获取公钥
func (s *SM2Cipher) GetPublicKey() *PublicKey {
	return s.publicKey
}

// SetPrivateKey 设置私钥
func (s *SM2Cipher) SetPrivateKey(privateKey *PrivateKey) {
	s.privateKey = privateKey
	s.publicKey = &privateKey.PublicKey
}

// SetPublicKey 设置公钥
func (s *SM2Cipher) SetPublicKey(publicKey *PublicKey) {
	s.publicKey = publicKey
}

// SavePrivateKeyToFile 保存私钥到文件
func (s *SM2Cipher) SavePrivateKeyToFile(filename string) error {
	if s.privateKey == nil {
		return errors.New("私钥未生成")
	}

	keyBytes, err := x509.WritePrivateKeyToPem(s.privateKey, nil)
	if err != nil {
		return fmt.Errorf("序列化私钥失败: %w", err)
	}

	return os.WriteFile(filename, keyBytes, 0600)
}

// SavePublicKeyToFile 保存公钥到文件
func (s *SM2Cipher) SavePublicKeyToFile(filename string) error {
	if s.publicKey == nil {
		return errors.New("公钥未生成")
	}

	keyBytes, err := x509.WritePublicKeyToPem(s.publicKey)
	if err != nil {
		return fmt.Errorf("序列化公钥失败: %w", err)
	}

	return os.WriteFile(filename, keyBytes, 0644)
}

// LoadPrivateKeyFromFile 从文件加载私钥
func (s *SM2Cipher) LoadPrivateKeyFromFile(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("读取文件失败: %w", err)
	}

	privateKey, err := x509.ReadPrivateKeyFromPem(data, nil)
	if err != nil {
		return fmt.Errorf("解析私钥失败: %w", err)
	}

	s.privateKey = privateKey
	s.publicKey = &privateKey.PublicKey
	return nil
}

// LoadPublicKeyFromFile 从文件加载公钥
func (s *SM2Cipher) LoadPublicKeyFromFile(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("读取文件失败: %w", err)
	}

	publicKey, err := x509.ReadPublicKeyFromPem(data)
	if err != nil {
		return fmt.Errorf("解析公钥失败: %w", err)
	}

	s.publicKey = publicKey
	return nil
}

// GetPublicKeyHex 获取公钥十六进制格式
func (s *SM2Cipher) GetPublicKeyHex() string {
	if s.publicKey == nil {
		return ""
	}

	x := s.publicKey.X.Bytes()
	y := s.publicKey.Y.Bytes()

	publicKey := make([]byte, 1+len(x)+len(y))
	publicKey[0] = 0x04 // 未压缩格式标识
	copy(publicKey[1:], x)
	copy(publicKey[1+len(x):], y)

	return hex.EncodeToString(publicKey)
}

// GetPublicKeyBase64 获取公钥 Base64 格式
func (s *SM2Cipher) GetPublicKeyBase64() string {
	if s.publicKey == nil {
		return ""
	}

	x := s.publicKey.X.Bytes()
	y := s.publicKey.Y.Bytes()

	publicKey := make([]byte, 1+len(x)+len(y))
	publicKey[0] = 0x04
	copy(publicKey[1:], x)
	copy(publicKey[1+len(x):], y)

	return base64.StdEncoding.EncodeToString(publicKey)
}
