package aes

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// PaddingMode 补码模式
type PaddingMode int

const (
	PaddingNoPadding PaddingMode = iota
	PaddingZeroPadding
	PaddingPKCS5Padding
	PaddingPKCS7Padding
	PaddingX923Padding
	PaddingISO10126Padding
	PaddingISO97971Padding
	PaddingISO7816_4Padding
	PaddingPBOC2Padding
	PaddingTBCPadding
	PaddingPKCS1Padding
)

func (p PaddingMode) String() string {
	switch p {
	case PaddingNoPadding:
		return "NoPadding"
	case PaddingZeroPadding:
		return "ZeroPadding"
	case PaddingPKCS5Padding:
		return "PKCS5Padding"
	case PaddingPKCS7Padding:
		return "PKCS7Padding"
	case PaddingX923Padding:
		return "X923Padding"
	case PaddingISO10126Padding:
		return "ISO10126Padding"
	case PaddingISO97971Padding:
		return "ISO97971Padding"
	case PaddingISO7816_4Padding:
		return "ISO7816_4Padding"
	case PaddingPBOC2Padding:
		return "PBOC2Padding"
	case PaddingTBCPadding:
		return "TBCPadding"
	case PaddingPKCS1Padding:
		return "PKCS1Padding"
	default:
		return "Unknown"
	}
}

// AESConfig AES 配置
type AESConfig struct {
	KeySize int // 密钥长度：128, 192, 256（对应 16, 24, 32 字节）
}

// AESCipher AES 加密工具
type AESCipher struct {
	key    []byte
	block  cipher.Block
	config *AESConfig
}

// NewAES 创建 AES 工具实例
func NewAES(keySize int) *AESCipher {
	if keySize == 0 {
		keySize = 256 // 默认 256 位
	}
	return &AESCipher{
		config: &AESConfig{KeySize: keySize},
	}
}

// NewAESWithKey 使用指定密钥创建 AES 实例
func NewAESWithKey(key []byte) (*AESCipher, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, errors.New("密钥长度必须是 16、24 或 32 字节（对应 AES-128、AES-192、AES-256）")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("创建 AES cipher 失败: %w", err)
	}

	return &AESCipher{
		key:   key,
		block: block,
	}, nil
}

// GenerateKey 生成随机密钥
func (a *AESCipher) GenerateKey() ([]byte, error) {
	key := make([]byte, a.config.KeySize/8)
	_, err := rand.Read(key)
	if err != nil {
		return nil, fmt.Errorf("生成密钥失败: %w", err)
	}

	a.key = key
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("创建 AES cipher 失败: %w", err)
	}
	a.block = block

	return key, nil
}

// GenerateKeyFromString 从字符串生成密钥（使用 SHA256 哈希）
func (a *AESCipher) GenerateKeyFromString(password string) []byte {
	hash := sha256.Sum256([]byte(password))
	key := hash[:a.config.KeySize/8]

	a.key = key
	block, _ := aes.NewCipher(key)
	a.block = block

	return key
}

// EncryptWithCBC 使用 CBC 模式加密
func (a *AESCipher) EncryptWithCBC(plaintext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	// PKCS7 填充
	plaintextBytes := []byte(plaintext)
	blockSize := a.block.BlockSize()
	padding := blockSize - len(plaintextBytes)%blockSize
	padText := append(plaintextBytes, bytes.Repeat([]byte{byte(padding)}, padding)...)

	// 生成随机 IV
	ciphertext := make([]byte, blockSize+len(padText))
	iv := ciphertext[:blockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", fmt.Errorf("生成 IV 失败: %w", err)
	}

	// CBC 模式加密
	mode := cipher.NewCBCEncrypter(a.block, iv)
	mode.CryptBlocks(ciphertext[blockSize:], padText)

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// EncryptWithCBCAndPadding 使用 CBC 模式加密，支持自定义补码模式
func (a *AESCipher) EncryptWithCBCAndPadding(plaintext string, mode PaddingMode) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	padding := NewPadding()
	blockSize := a.block.BlockSize()

	paddedData, err := padding.Pad([]byte(plaintext), blockSize, mode)
	if err != nil {
		return "", fmt.Errorf("补码失败: %w", err)
	}

	ciphertext := make([]byte, blockSize+len(paddedData))
	iv := ciphertext[:blockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", fmt.Errorf("生成 IV 失败: %w", err)
	}

	cbcMode := cipher.NewCBCEncrypter(a.block, iv)
	cbcMode.CryptBlocks(ciphertext[blockSize:], paddedData)

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptWithCBC 使用 CBC 模式解密
func (a *AESCipher) DecryptWithCBC(ciphertext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	// Base64 解码
	ciphertextBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	blockSize := a.block.BlockSize()
	if len(ciphertextBytes) < blockSize {
		return "", errors.New("密文过短")
	}

	// CBC 模式解密
	iv := ciphertextBytes[:blockSize]
	ciphertextBytes = ciphertextBytes[blockSize:]
	if len(ciphertextBytes)%blockSize != 0 {
		return "", errors.New("密文长度无效")
	}

	mode := cipher.NewCBCDecrypter(a.block, iv)
	mode.CryptBlocks(ciphertextBytes, ciphertextBytes)

	// 去除 PKCS7 填充
	plaintextBytes, err := a.pkcs7Unpad(ciphertextBytes)
	if err != nil {
		return "", err
	}

	return string(plaintextBytes), nil
}

// DecryptWithCBCAndPadding 使用 CBC 模式解密，支持自定义补码模式
func (a *AESCipher) DecryptWithCBCAndPadding(ciphertext string, mode PaddingMode) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	blockSize := a.block.BlockSize()
	if len(ciphertextBytes) < blockSize {
		return "", errors.New("密文过短")
	}

	iv := ciphertextBytes[:blockSize]
	ciphertextBytes = ciphertextBytes[blockSize:]

	if len(ciphertextBytes)%blockSize != 0 {
		return "", errors.New("密文长度无效")
	}

	cbcMode := cipher.NewCBCDecrypter(a.block, iv)
	cbcMode.CryptBlocks(ciphertextBytes, ciphertextBytes)

	padding := NewPadding()
	unpaddedData, err := padding.Unpad(ciphertextBytes, mode)
	if err != nil {
		return "", fmt.Errorf("去补码失败: %w", err)
	}

	return string(unpaddedData), nil
}

// EncryptWithGCM 使用 GCM 模式加密（推荐）
func (a *AESCipher) EncryptWithGCM(plaintext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	gcm, err := cipher.NewGCM(a.block)
	if err != nil {
		return "", fmt.Errorf("创建 GCM 失败: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("生成 nonce 失败: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptWithGCM 使用 GCM 模式解密（推荐）
func (a *AESCipher) DecryptWithGCM(ciphertext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	gcm, err := cipher.NewGCM(a.block)
	if err != nil {
		return "", fmt.Errorf("创建 GCM 失败: %w", err)
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertextBytes) < nonceSize {
		return "", errors.New("密文过短")
	}

	nonce, ciphertextBytes := ciphertextBytes[:nonceSize], ciphertextBytes[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}

	return string(plaintext), nil
}

// EncryptWithCFB 使用 CFB 模式加密
func (a *AESCipher) EncryptWithCFB(plaintext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	ciphertext := make([]byte, aes.BlockSize+len([]byte(plaintext)))
	iv := ciphertext[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", fmt.Errorf("生成 IV 失败: %w", err)
	}

	stream := cipher.NewCFBEncrypter(a.block, iv)
	stream.XORKeyStream(ciphertext[aes.BlockSize:], []byte(plaintext))

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptWithCFB 使用 CFB 模式解密
func (a *AESCipher) DecryptWithCFB(ciphertext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	if len(ciphertextBytes) < aes.BlockSize {
		return "", errors.New("密文过短")
	}

	iv := ciphertextBytes[:aes.BlockSize]
	ciphertextBytes = ciphertextBytes[aes.BlockSize:]

	stream := cipher.NewCFBDecrypter(a.block, iv)
	stream.XORKeyStream(ciphertextBytes, ciphertextBytes)

	return string(ciphertextBytes), nil
}

// EncryptWithCTR 使用 CTR 模式加密
func (a *AESCipher) EncryptWithCTR(plaintext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	ciphertext := make([]byte, aes.BlockSize+len([]byte(plaintext)))
	iv := ciphertext[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", fmt.Errorf("生成 IV 失败: %w", err)
	}

	stream := cipher.NewCTR(a.block, iv)
	stream.XORKeyStream(ciphertext[aes.BlockSize:], []byte(plaintext))

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptWithCTR 使用 CTR 模式解密
func (a *AESCipher) DecryptWithCTR(ciphertext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	if len(ciphertextBytes) < aes.BlockSize {
		return "", errors.New("密文过短")
	}

	iv := ciphertextBytes[:aes.BlockSize]
	ciphertextBytes = ciphertextBytes[aes.BlockSize:]

	stream := cipher.NewCTR(a.block, iv)
	stream.XORKeyStream(ciphertextBytes, ciphertextBytes)

	return string(ciphertextBytes), nil
}

// EncryptWithECB 使用 ECB 模式加密（不推荐，不安全）
func (a *AESCipher) EncryptWithECB(plaintext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	// PKCS7 填充
	plaintextBytes := []byte(plaintext)
	blockSize := a.block.BlockSize()
	padding := blockSize - len(plaintextBytes)%blockSize
	padText := append(plaintextBytes, bytes.Repeat([]byte{byte(padding)}, padding)...)

	ciphertext := make([]byte, len(padText))
	for i := 0; i < len(padText); i += blockSize {
		a.block.Encrypt(ciphertext[i:i+blockSize], padText[i:i+blockSize])
	}

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// EncryptWithECBAndPadding 使用 ECB 模式加密，支持自定义补码模式
func (a *AESCipher) EncryptWithECBAndPadding(plaintext string, mode PaddingMode) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	padding := NewPadding()
	blockSize := a.block.BlockSize()

	paddedData, err := padding.Pad([]byte(plaintext), blockSize, mode)
	if err != nil {
		return "", fmt.Errorf("补码失败: %w", err)
	}

	ciphertext := make([]byte, len(paddedData))
	for i := 0; i < len(paddedData); i += blockSize {
		a.block.Encrypt(ciphertext[i:i+blockSize], paddedData[i:i+blockSize])
	}

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptWithECBAndPadding 使用 ECB 模式解密，支持自定义补码模式
func (a *AESCipher) DecryptWithECBAndPadding(ciphertext string, mode PaddingMode) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	blockSize := a.block.BlockSize()
	if len(ciphertextBytes)%blockSize != 0 {
		return "", errors.New("密文长度无效")
	}

	plaintextBytes := make([]byte, len(ciphertextBytes))
	for i := 0; i < len(ciphertextBytes); i += blockSize {
		a.block.Decrypt(plaintextBytes[i:i+blockSize], ciphertextBytes[i:i+blockSize])
	}

	padding := NewPadding()
	unpaddedData, err := padding.Unpad(plaintextBytes, mode)
	if err != nil {
		return "", fmt.Errorf("去补码失败: %w", err)
	}

	return string(unpaddedData), nil
}

// DecryptWithECB 使用 ECB 模式解密（不推荐，不安全）
func (a *AESCipher) DecryptWithECB(ciphertext string) (string, error) {
	if a.block == nil {
		return "", errors.New("密钥未设置，请先调用 GenerateKey() 或 SetKey()")
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 解码失败: %w", err)
	}

	blockSize := a.block.BlockSize()
	if len(ciphertextBytes)%blockSize != 0 {
		return "", errors.New("密文长度无效")
	}

	plaintextBytes := make([]byte, len(ciphertextBytes))
	for i := 0; i < len(ciphertextBytes); i += blockSize {
		a.block.Decrypt(plaintextBytes[i:i+blockSize], ciphertextBytes[i:i+blockSize])
	}

	// 去除 PKCS7 填充
	plaintextBytes, err = a.pkcs7Unpad(plaintextBytes)
	if err != nil {
		return "", err
	}

	return string(plaintextBytes), nil
}

// SetKey 设置密钥
func (a *AESCipher) SetKey(key []byte) error {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return errors.New("密钥长度必须是 16、24 或 32 字节（对应 AES-128、AES-192、AES-256）")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("创建 AES cipher 失败: %w", err)
	}

	a.key = key
	a.block = block
	return nil
}

// GetKey 获取密钥
func (a *AESCipher) GetKey() []byte {
	return a.key
}

// GetKeyString 获取密钥的 Base64 字符串
func (a *AESCipher) GetKeyString() string {
	return base64.StdEncoding.EncodeToString(a.key)
}

// pkcs7Unpad PKCS7 去填充
func (a *AESCipher) pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	padding := int(data[len(data)-1])
	if padding > len(data) {
		return nil, errors.New("填充无效")
	}
	return data[:len(data)-padding], nil
}

// Padding 补码函数集合
type Padding struct{}

// NewPadding 创建补码实例
func NewPadding() *Padding {
	return &Padding{}
}

// Pad 应用指定的补码模式
func (p *Padding) Pad(data []byte, blockSize int, mode PaddingMode) ([]byte, error) {
	if blockSize <= 0 {
		return nil, errors.New("块大小必须大于0")
	}

	switch mode {
	case PaddingNoPadding:
		// 不填充，数据长度必须是块大小的倍数
		if len(data)%blockSize != 0 {
			return nil, errors.New("NoPadding 模式要求数据长度是块大小的倍数")
		}
		return data, nil
	case PaddingZeroPadding:
		return p.zeroPad(data, blockSize)
	case PaddingPKCS5Padding:
		return p.pkcs5Pad(data, blockSize)
	case PaddingPKCS7Padding:
		return p.pkcs7Pad(data, blockSize)
	case PaddingX923Padding:
		return p.x923Pad(data, blockSize)
	case PaddingISO10126Padding:
		return p.iso10126Pad(data, blockSize)
	case PaddingISO97971Padding:
		return p.iso97971Pad(data, blockSize)
	case PaddingISO7816_4Padding:
		return p.iso7816_4Pad(data, blockSize)
	case PaddingPBOC2Padding:
		return p.pboc2Pad(data, blockSize)
	case PaddingTBCPadding:
		return p.tbcPad(data, blockSize)
	case PaddingPKCS1Padding:
		return p.pkcs1Pad(data, blockSize)
	default:
		return nil, fmt.Errorf("不支持的补码模式: %s", mode)
	}
}

// Unpad 去除指定补码模式的填充
func (p *Padding) Unpad(data []byte, mode PaddingMode) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}

	switch mode {
	case PaddingNoPadding:
		return data, nil
	case PaddingZeroPadding:
		return p.zeroUnpad(data)
	case PaddingPKCS5Padding:
		return p.pkcs5Unpad(data)
	case PaddingPKCS7Padding:
		return p.pkcs7Unpad(data)
	case PaddingX923Padding:
		return p.x923Unpad(data)
	case PaddingISO10126Padding:
		return p.iso10126Unpad(data)
	case PaddingISO97971Padding:
		return p.iso97971Unpad(data)
	case PaddingISO7816_4Padding:
		return p.iso7816_4Unpad(data)
	case PaddingPBOC2Padding:
		return p.pboc2Unpad(data)
	case PaddingTBCPadding:
		return p.tbcUnpad(data)
	case PaddingPKCS1Padding:
		return p.pkcs1Unpad(data)
	default:
		return nil, fmt.Errorf("不支持的补码模式: %s", mode)
	}
}

// ZeroPadding 用 0x00 填充
func (p *Padding) zeroPad(data []byte, blockSize int) ([]byte, error) {
	paddingLen := blockSize - (len(data) % blockSize)
	return append(data, bytes.Repeat([]byte{0x00}, paddingLen)...), nil
}

// zeroUnpad 去除 ZeroPadding 填充
func (p *Padding) zeroUnpad(data []byte) ([]byte, error) {
	// 从后往前找第一个非零字节
	i := len(data) - 1
	for i >= 0 && data[i] == 0x00 {
		i--
	}
	return data[:i+1], nil
}

// PKCS5Padding PKCS#5 填充（块大小为8的 PKCS7 简化版）
func (p *Padding) pkcs5Pad(data []byte, blockSize int) ([]byte, error) {
	paddingLen := blockSize - (len(data) % blockSize)
	padText := bytes.Repeat([]byte{byte(paddingLen)}, paddingLen)
	return append(data, padText...), nil
}

// pkcs5Unpad 去除 PKCS5 填充
func (p *Padding) pkcs5Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	padding := int(data[len(data)-1])
	if padding > len(data) || padding == 0 {
		return nil, errors.New("无效的 PKCS5 填充")
	}
	// 验证填充字节的正确性
	for i := len(data) - padding; i < len(data); i++ {
		if data[i] != byte(padding) {
			return nil, errors.New("PKCS5 填充验证失败")
		}
	}
	return data[:len(data)-padding], nil
}

// PKCS7Padding PKCS#7 填充
func (p *Padding) pkcs7Pad(data []byte, blockSize int) ([]byte, error) {
	paddingLen := blockSize - (len(data) % blockSize)
	padText := bytes.Repeat([]byte{byte(paddingLen)}, paddingLen)
	return append(data, padText...), nil
}

// pkcs7Unpad 去除 PKCS7 填充
func (p *Padding) pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	padding := int(data[len(data)-1])
	if padding > len(data) || padding == 0 {
		return nil, errors.New("无效的 PKCS7 填充")
	}
	// 验证填充字节的正确性
	for i := len(data) - padding; i < len(data); i++ {
		if data[i] != byte(padding) {
			return nil, errors.New("PKCS7 填充验证失败")
		}
	}
	return data[:len(data)-padding], nil
}

// X923Padding ANSI X9.23 填充：用0x00填充，最后一个字节为填充长度
func (p *Padding) x923Pad(data []byte, blockSize int) ([]byte, error) {
	paddingLen := blockSize - (len(data) % blockSize)
	padText := append(bytes.Repeat([]byte{0x00}, paddingLen-1), byte(paddingLen))
	return append(data, padText...), nil
}

// x923Unpad 去除 ANSI X9.23 填充
func (p *Padding) x923Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	padding := int(data[len(data)-1])
	if padding > len(data) || padding == 0 {
		return nil, errors.New("无效的 X9.23 填充")
	}
	// 验证填充部分是否为 0x00
	for i := len(data) - padding; i < len(data)-1; i++ {
		if data[i] != 0x00 {
			return nil, errors.New("X9.23 填充验证失败")
		}
	}
	return data[:len(data)-padding], nil
}

// ISO10126Padding ISO/IEC 10126 填充：随机字节填充，最后一个字节为填充长度
func (p *Padding) iso10126Pad(data []byte, blockSize int) ([]byte, error) {
	paddingLen := blockSize - (len(data) % blockSize)
	if paddingLen == 1 {
		return append(data, 0x01), nil
	}
	// 生成随机填充（除最后一个字节外）
	padText := make([]byte, paddingLen)
	if _, err := rand.Read(padText[:paddingLen-1]); err != nil {
		return nil, fmt.Errorf("生成随机填充失败: %w", err)
	}
	padText[paddingLen-1] = byte(paddingLen)
	return append(data, padText...), nil
}

// iso10126Unpad 去除 ISO/IEC 10126 填充
func (p *Padding) iso10126Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	padding := int(data[len(data)-1])
	if padding > len(data) || padding == 0 {
		return nil, errors.New("无效的 ISO10126 填充")
	}
	return data[:len(data)-padding], nil
}

// ISO97971Padding ISO/IEC 9797-1 Padding Method 2：先加一个 0x80，再补 0x00
func (p *Padding) iso97971Pad(data []byte, blockSize int) ([]byte, error) {
	paddingLen := blockSize - (len(data) % blockSize)
	padText := append([]byte{0x80}, bytes.Repeat([]byte{0x00}, paddingLen-1)...)
	return append(data, padText...), nil
}

// iso97971Unpad 去除 ISO/IEC 9797-1 填充
func (p *Padding) iso97971Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	// 从后往前找第一个 0x80
	i := len(data) - 1
	for i >= 0 && data[i] == 0x00 {
		i--
	}
	if i < 0 || data[i] != 0x80 {
		return nil, errors.New("无效的 ISO97971 填充")
	}
	return data[:i], nil
}

// ISO7816_4Padding ISO/IEC 7816-4 填充：先加 0x80，再补 0x00（与 ISO97971 相同）
func (p *Padding) iso7816_4Pad(data []byte, blockSize int) ([]byte, error) {
	return p.iso97971Pad(data, blockSize)
}

// iso7816_4Unpad 去除 ISO/IEC 7816-4 填充
func (p *Padding) iso7816_4Unpad(data []byte) ([]byte, error) {
	return p.iso97971Unpad(data)
}

// PBOC2Padding 中国人民银行 PBOC 2.0 标准填充：与 ISO97971 相同
func (p *Padding) pboc2Pad(data []byte, blockSize int) ([]byte, error) {
	return p.iso97971Pad(data, blockSize)
}

// pboc2Unpad 去除 PBOC 2.0 填充
func (p *Padding) pboc2Unpad(data []byte) ([]byte, error) {
	return p.iso97971Unpad(data)
}

// TBCPadding TBC (Trailing Bit Compliment) 填充：1和0交替填充
func (p *Padding) tbcPad(data []byte, blockSize int) ([]byte, error) {
	paddingLen := blockSize - (len(data) % blockSize)
	padText := make([]byte, paddingLen)
	for i := 0; i < paddingLen; i++ {
		if i%2 == 0 {
			padText[i] = 0x80 // 10000000
		} else {
			padText[i] = 0x7F // 01111111
		}
	}
	return append(data, padText...), nil
}

// tbcUnpad 去除 TBC 填充
func (p *Padding) tbcUnpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}

	// TBC 填充模式: 0x80, 0x7F, 0x80, 0x7F...
	// 填充从 0x80 开始，然后交替 0x7F, 0x80...
	// 从后往前看：...0x80, 0x7F, 0x80

	// 找填充的起始位置
	// 从数据末尾开始往前找，检查是否符合 TBC 模式

	paddingStart := len(data) // 初始设为末尾，表示没找到填充
	i := len(data) - 1
	posFromEnd := 0 // 从末尾开始计数 (0=最后一个, 1=倒数第二个, ...)

	for i >= 0 {
		// 根据从末尾的位置判断期望的字节
		// posFromEnd=0 -> 期望 0x80 (如果是偶数长度填充) 或 0x7F (如果是奇数长度填充)
		// 由于填充从 0x80 开始，所以：
		//   填充长度为1: [0x80] -> 从后看: [0x80] (posFromEnd=0期望0x80)
		//   填充长度为2: [0x80,0x7F] -> 从后看: [0x7F,0x80] (posFromEnd=0期望0x7F, posFromEnd=1期望0x80)
		//   填充长度为3: [0x80,0x7F,0x80] -> 从后看: [0x80,0x7F,0x80] (posFromEnd=0期望0x80, posFromEnd=1期望0x7F, posFromEnd=2期望0x80)
		// 所以 posFromEnd 为偶数时期望 0x80，奇数时期望 0x7F

		expected := byte(0x80)
		if posFromEnd%2 == 1 {
			expected = 0x7F
		}

		if data[i] == expected {
			// 符合 TBC 模式，继续往前
			paddingStart = i
			i--
			posFromEnd++
		} else {
			// 不符合模式，停止
			break
		}
	}

	// 如果没找到填充或填充无效，返回原始数据
	if paddingStart == len(data) {
		return data, nil
	}

	// 验证填充部分
	padding := data[paddingStart:]
	if len(padding) == 0 {
		return data, nil
	}

	// 填充必须以 0x80 开头
	if padding[0] != 0x80 {
		return data, nil
	}

	// 验证整个填充序列是否正确
	for j, b := range padding {
		expected := byte(0x80)
		if j%2 == 0 {
			expected = 0x80
		} else {
			expected = 0x7F
		}
		if b != expected {
			return data, nil
		}
	}

	return data[:paddingStart], nil
}

// PKCS1Padding PKCS#1 v1.5 填充（主要用于 RSA，但也可用于对称加密）
// 格式: 0x00 || 0x02 || PS || 0x00 || M
// 其中 PS 是至少 8 个字节的非零随机数
func (p *Padding) pkcs1Pad(data []byte, blockSize int) ([]byte, error) {
	// PKCS#1 填充最少需要 11 字节: 2 + 8 + 1
	minPadLen := 11
	if blockSize < minPadLen {
		return nil, fmt.Errorf("块大小太小, PKCS#1 填充最少需要 %d 字节", minPadLen)
	}

	dataLen := len(data)
	if dataLen > blockSize-11 {
		return nil, fmt.Errorf("数据过长, PKCS#1 填充最多支持 %d 字节数据", blockSize-11)
	}

	// 填充长度 = 块大小 - 数据长度 - 3 (0x00, 0x02, 0x00)
	psLen := blockSize - dataLen - 3

	// 生成 PS: 非零随机字节
	ps := make([]byte, psLen)
	for {
		_, err := rand.Read(ps)
		if err != nil {
			return nil, fmt.Errorf("生成随机填充失败: %w", err)
		}

		// 确保所有字节都不为零
		allNonZero := true
		for _, b := range ps {
			if b == 0 {
				allNonZero = false
				break
			}
		}
		if allNonZero {
			break
		}
	}

	// 构造填充: 0x00 || 0x02 || PS || 0x00 || data
	result := make([]byte, blockSize)
	result[0] = 0x00
	result[1] = 0x02
	copy(result[2:], ps)
	result[2+psLen] = 0x00
	copy(result[3+psLen:], data)

	return result, nil
}

// pkcs1Unpad 去除 PKCS#1 v1.5 填充
func (p *Padding) pkcs1Unpad(data []byte) ([]byte, error) {
	if len(data) < 11 {
		return nil, errors.New("数据长度不足，无法进行 PKCS#1 去填充")
	}

	// 验证格式: 0x00 || 0x02
	if data[0] != 0x00 {
		return nil, errors.New("PKCS#1 填充格式错误: 第一个字节应该是 0x00")
	}
	if data[1] != 0x02 {
		return nil, errors.New("PKCS#1 填充格式错误: 第二个字节应该是 0x02")
	}

	// 查找分隔符 0x00
	// 从索引 2 开始查找第一个 0x00
	sepIndex := -1
	for i := 2; i < len(data); i++ {
		if data[i] == 0x00 {
			sepIndex = i
			break
		}
	}

	if sepIndex == -1 {
		return nil, errors.New("PKCS#1 填充格式错误: 未找到分隔符 0x00")
	}

	// PS 至少需要 8 字节
	psLen := sepIndex - 2
	if psLen < 8 {
		return nil, fmt.Errorf("PKCS#1 填充格式错误: PS 长度过短, 至少需要 8 字节, 实际 %d", psLen)
	}

	// 返回分隔符后的数据
	return data[sepIndex+1:], nil
}
