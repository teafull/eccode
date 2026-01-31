package rsa

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// RSAConfig RSA 配置
type RSAConfig struct {
	KeySize int // 密钥长度：1024, 2048, 3072, 4096
}

// RSACipher RSA 加密工具
type RSACipher struct {
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	config     *RSAConfig
}

// NewRSA 创建 RSA 工具实例
func NewRSA(keySize int) *RSACipher {
	if keySize == 0 {
		keySize = 2048 // 默认 2048 位
	}
	return &RSACipher{
		config: &RSAConfig{KeySize: keySize},
	}
}

// GenerateKeyPair 生成 RSA 密钥对
func (r *RSACipher) GenerateKeyPair() error {
	privateKey, err := rsa.GenerateKey(rand.Reader, r.config.KeySize)
	if err != nil {
		return fmt.Errorf("生成密钥对失败: %w", err)
	}
	r.privateKey = privateKey
	r.publicKey = &privateKey.PublicKey
	return nil
}

// GetPrivateKey 获取私钥
func (r *RSACipher) GetPrivateKey() *rsa.PrivateKey {
	return r.privateKey
}

// GetPublicKey 获取公钥
func (r *RSACipher) GetPublicKey() *rsa.PublicKey {
	return r.publicKey
}

// SetPrivateKey 设置私钥
func (r *RSACipher) SetPrivateKey(privateKey *rsa.PrivateKey) {
	r.privateKey = privateKey
	r.publicKey = &privateKey.PublicKey
}

// SetPublicKey 设置公钥
func (r *RSACipher) SetPublicKey(publicKey *rsa.PublicKey) {
	r.publicKey = publicKey
}

// EncryptWithPKCS1v15 使用 PKCS1 v1.5 填充加密
func (r *RSACipher) EncryptWithPKCS1v15(plaintext string) (string, error) {
	if r.publicKey == nil {
		return "", errors.New("公钥未设置")
	}

	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, r.publicKey, []byte(plaintext))
	if err != nil {
		return "", fmt.Errorf("加密失败: %w", err)
	}

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// EncryptWithOAEP 使用 OAEP 填充加密（推荐）
func (r *RSACipher) EncryptWithOAEP(plaintext string) (string, error) {
	if r.publicKey == nil {
		return "", errors.New("公钥未设置")
	}

	label := []byte("")
	hash := sha256.New()

	ciphertext, err := rsa.EncryptOAEP(hash, rand.Reader, r.publicKey, []byte(plaintext), label)
	if err != nil {
		return "", fmt.Errorf("加密失败: %w", err)
	}

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptWithPKCS1v15 使用 PKCS1 v1.5 填充解密
func (r *RSACipher) DecryptWithPKCS1v15(ciphertext string) (string, error) {
	if r.privateKey == nil {
		return "", errors.New("私钥未设置")
	}

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	plaintext, err := rsa.DecryptPKCS1v15(rand.Reader, r.privateKey, data)
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}

	return string(plaintext), nil
}

// DecryptWithOAEP 使用 OAEP 填充解密（推荐）
func (r *RSACipher) DecryptWithOAEP(ciphertext string) (string, error) {
	if r.privateKey == nil {
		return "", errors.New("私钥未设置")
	}

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	label := []byte("")
	hash := sha256.New()

	plaintext, err := rsa.DecryptOAEP(hash, rand.Reader, r.privateKey, data, label)
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}

	return string(plaintext), nil
}

// SignWithSHA256 使用 SHA256 签名
func (r *RSACipher) SignWithSHA256(message string) (string, error) {
	if r.privateKey == nil {
		return "", errors.New("私钥未设置")
	}

	hashed := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, r.privateKey, crypto.SHA256, hashed[:])
	if err != nil {
		return "", fmt.Errorf("签名失败: %w", err)
	}

	return base64.StdEncoding.EncodeToString(signature), nil
}

// SignWithSHA512 使用 SHA512 签名
func (r *RSACipher) SignWithSHA512(message string) (string, error) {
	if r.privateKey == nil {
		return "", errors.New("私钥未设置")
	}

	hashed := sha512.Sum512([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, r.privateKey, crypto.SHA512, hashed[:])
	if err != nil {
		return "", fmt.Errorf("签名失败: %w", err)
	}

	return base64.StdEncoding.EncodeToString(signature), nil
}

// VerifyWithSHA256 使用 SHA256 验证签名
func (r *RSACipher) VerifyWithSHA256(message, signature string) error {
	if r.publicKey == nil {
		return errors.New("公钥未设置")
	}

	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("base64 解码失败: %w", err)
	}

	hashed := sha256.Sum256([]byte(message))
	return rsa.VerifyPKCS1v15(r.publicKey, crypto.SHA256, hashed[:], sig)
}

// VerifyWithSHA512 使用 SHA512 验证签名
func (r *RSACipher) VerifyWithSHA512(message, signature string) error {
	if r.publicKey == nil {
		return errors.New("公钥未设置")
	}

	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("base64 解码失败: %w", err)
	}

	hashed := sha512.Sum512([]byte(message))
	return rsa.VerifyPKCS1v15(r.publicKey, crypto.SHA512, hashed[:], sig)
}

// SavePrivateKeyToFile 保存私钥到文件
func (r *RSACipher) SavePrivateKeyToFile(filename string) error {
	if r.privateKey == nil {
		return errors.New("私钥未生成")
	}

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("创建文件失败: %w", err)
	}
	defer file.Close()

	privateKeyBytes := x509.MarshalPKCS1PrivateKey(r.privateKey)
	privateKeyPEM := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyBytes,
	}

	return pem.Encode(file, privateKeyPEM)
}

// SavePublicKeyToFile 保存公钥到文件
func (r *RSACipher) SavePublicKeyToFile(filename string) error {
	if r.publicKey == nil {
		return errors.New("公钥未生成")
	}

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("创建文件失败: %w", err)
	}
	defer file.Close()

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(r.publicKey)
	if err != nil {
		return fmt.Errorf("序列化公钥失败: %w", err)
	}

	publicKeyPEM := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	}

	return pem.Encode(file, publicKeyPEM)
}

// LoadPrivateKeyFromFile 从文件加载私钥
func (r *RSACipher) LoadPrivateKeyFromFile(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("读取文件失败: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("解析 PEM 格式失败")
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析私钥失败: %w", err)
	}

	r.privateKey = privateKey
	r.publicKey = &privateKey.PublicKey
	return nil
}

// LoadPublicKeyFromFile 从文件加载公钥
func (r *RSACipher) LoadPublicKeyFromFile(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("读取文件失败: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("解析 PEM 格式失败")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析公钥失败: %w", err)
	}

	r.publicKey = publicKey.(*rsa.PublicKey)
	return nil
}

// GetPrivateKeyString 获取私钥字符串
func (r *RSACipher) GetPrivateKeyString() (string, error) {
	if r.privateKey == nil {
		return "", errors.New("私钥未生成")
	}

	privateKeyBytes := x509.MarshalPKCS1PrivateKey(r.privateKey)
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyBytes,
	})

	return string(privateKeyPEM), nil
}

// GetPublicKeyString 获取公钥字符串
func (r *RSACipher) GetPublicKeyString() (string, error) {
	if r.publicKey == nil {
		return "", errors.New("公钥未生成")
	}

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(r.publicKey)
	if err != nil {
		return "", fmt.Errorf("序列化公钥失败: %w", err)
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	})

	return string(publicKeyPEM), nil
}

// LoadPrivateKeyFromString 从字符串加载私钥
func (r *RSACipher) LoadPrivateKeyFromString(privateKeyPEM string) error {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return errors.New("解析 PEM 格式失败")
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析私钥失败: %w", err)
	}

	r.privateKey = privateKey
	r.publicKey = &privateKey.PublicKey
	return nil
}

// LoadPublicKeyFromString 从字符串加载公钥
func (r *RSACipher) LoadPublicKeyFromString(publicKeyPEM string) error {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return errors.New("解析 PEM 格式失败")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析公钥失败: %w", err)
	}

	r.publicKey = publicKey.(*rsa.PublicKey)
	return nil
}
