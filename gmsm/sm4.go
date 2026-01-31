package gmsm

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/tjfoc/gmsm/sm4"
)

// SM4Cipher SM4 加密工具
type SM4Cipher struct {
	key []byte
}

// NewSM4 创建 SM4 加密实例
func NewSM4(key []byte) (*SM4Cipher, error) {
	if len(key) != 16 {
		return nil, errors.New("SM4 密钥长度必须是 16 字节（128 位）")
	}

	return &SM4Cipher{
		key: key,
	}, nil
}

// NewSM4WithPassword 从密码生成 SM4 密钥
func NewSM4WithPassword(password string) *SM4Cipher {
	// 使用密码的前 16 字节作为密钥（实际应用中应使用 KDF 派生）
	key := make([]byte, 16)
	copy(key, []byte(password))
	return &SM4Cipher{key: key}
}

// GenerateKey 生成随机密钥
func (s *SM4Cipher) GenerateKey() ([]byte, error) {
	key := make([]byte, 16)
	_, err := rand.Read(key)
	if err != nil {
		return nil, fmt.Errorf("生成密钥失败: %w", err)
	}
	s.key = key
	return key, nil
}

// EncryptECB 使用 ECB 模式加密
func (s *SM4Cipher) EncryptECB(plaintext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	// PKCS7 填充
	plaintextBytes := []byte(plaintext)
	blockSize := block.BlockSize()
	padding := blockSize - len(plaintextBytes)%blockSize
	padText := append(plaintextBytes, bytes.Repeat([]byte{byte(padding)}, padding)...)

	ciphertext := make([]byte, len(padText))
	for i := 0; i < len(padText); i += blockSize {
		block.Encrypt(ciphertext[i:i+blockSize], padText[i:i+blockSize])
	}

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptECB 使用 ECB 模式解密
func (s *SM4Cipher) DecryptECB(ciphertext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	blockSize := block.BlockSize()
	if len(data)%blockSize != 0 {
		return "", errors.New("密文长度无效")
	}

	plaintext := make([]byte, len(data))
	for i := 0; i < len(data); i += blockSize {
		block.Decrypt(plaintext[i:i+blockSize], data[i:i+blockSize])
	}

	// 去除 PKCS7 填充
	plaintextBytes, err := pkcs7Unpad(plaintext)
	if err != nil {
		return "", err
	}

	return string(plaintextBytes), nil
}

// EncryptCBC 使用 CBC 模式加密
func (s *SM4Cipher) EncryptCBC(plaintext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	// PKCS7 填充
	plaintextBytes := []byte(plaintext)
	blockSize := block.BlockSize()
	padding := blockSize - len(plaintextBytes)%blockSize
	padText := append(plaintextBytes, bytes.Repeat([]byte{byte(padding)}, padding)...)

	// 生成随机 IV
	ciphertext := make([]byte, blockSize+len(padText))
	iv := ciphertext[:blockSize]
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("生成 IV 失败: %w", err)
	}

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext[blockSize:], padText)

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptCBC 使用 CBC 模式解密
func (s *SM4Cipher) DecryptCBC(ciphertext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	blockSize := block.BlockSize()
	if len(data) < blockSize {
		return "", errors.New("密文过短")
	}

	iv := data[:blockSize]
	data = data[blockSize:]
	if len(data)%blockSize != 0 {
		return "", errors.New("密文长度无效")
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(data, data)

	// 去除 PKCS7 填充
	plaintextBytes, err := pkcs7Unpad(data)
	if err != nil {
		return "", err
	}

	return string(plaintextBytes), nil
}

// EncryptCFB 使用 CFB 模式加密
func (s *SM4Cipher) EncryptCFB(plaintext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	ciphertext := make([]byte, sm4.BlockSize+len([]byte(plaintext)))
	iv := ciphertext[:sm4.BlockSize]
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("生成 IV 失败: %w", err)
	}

	stream := cipher.NewCFBEncrypter(block, iv)
	stream.XORKeyStream(ciphertext[sm4.BlockSize:], []byte(plaintext))

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptCFB 使用 CFB 模式解密
func (s *SM4Cipher) DecryptCFB(ciphertext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	if len(data) < sm4.BlockSize {
		return "", errors.New("密文过短")
	}

	iv := data[:sm4.BlockSize]
	data = data[sm4.BlockSize:]

	stream := cipher.NewCFBDecrypter(block, iv)
	stream.XORKeyStream(data, data)

	return string(data), nil
}

// EncryptCTR 使用 CTR 模式加密
func (s *SM4Cipher) EncryptCTR(plaintext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	ciphertext := make([]byte, sm4.BlockSize+len([]byte(plaintext)))
	iv := ciphertext[:sm4.BlockSize]
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("生成 IV 失败: %w", err)
	}

	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(ciphertext[sm4.BlockSize:], []byte(plaintext))

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptCTR 使用 CTR 模式解密
func (s *SM4Cipher) DecryptCTR(ciphertext string) (string, error) {
	if len(s.key) != 16 {
		return "", errors.New("密钥未设置或长度错误")
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("创建 SM4 cipher 失败: %w", err)
	}

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	if len(data) < sm4.BlockSize {
		return "", errors.New("密文过短")
	}

	iv := data[:sm4.BlockSize]
	data = data[sm4.BlockSize:]

	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(data, data)

	return string(data), nil
}

// GetKey 获取密钥
func (s *SM4Cipher) GetKey() []byte {
	return s.key
}

// GetKeyString 获取密钥的 Base64 字符串
func (s *SM4Cipher) GetKeyString() string {
	return base64.StdEncoding.EncodeToString(s.key)
}

// SetKey 设置密钥
func (s *SM4Cipher) SetKey(key []byte) error {
	if len(key) != 16 {
		return errors.New("SM4 密钥长度必须是 16 字节（128 位）")
	}
	s.key = key
	return nil
}

// pkcs7Unpad PKCS7 去填充
func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	padding := int(data[len(data)-1])
	if padding > len(data) {
		return nil, errors.New("填充无效")
	}
	return data[:len(data)-padding], nil
}
