package ecc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
)

// CurveType 椭圆曲线类型
type CurveType string

const (
	CurveP224 CurveType = "P224"
	CurveP256 CurveType = "P256"
	CurveP384 CurveType = "P384"
	CurveP521 CurveType = "P521"
)

// HashType 哈希算法类型
type HashType string

const (
	HashSHA256 HashType = "SHA256"
	HashSHA384 HashType = "SHA384"
	HashSHA512 HashType = "SHA512"
)

// ECCConfig ECC 配置
type ECCConfig struct {
	Curve   CurveType // 椭圆曲线类型
	HashAlg HashType  // 哈希算法类型
}

// ECCSigner ECC 签名工具
type ECCSigner struct {
	config     *ECCConfig
	privateKey *ecdsa.PrivateKey
	publicKey  *ecdsa.PublicKey
}

// NewECC 创建 ECC 签名实例
func NewECC(curve CurveType) *ECCSigner {
	return &ECCSigner{
		config: &ECCConfig{
			Curve:   curve,
			HashAlg: HashSHA256, // 默认使用 SHA256
		},
	}
}

// NewECCWithHash 创建 ECC 签名实例并指定哈希算法
func NewECCWithHash(curve CurveType, hashAlg HashType) *ECCSigner {
	return &ECCSigner{
		config: &ECCConfig{
			Curve:   curve,
			HashAlg: hashAlg,
		},
	}
}

// getCurve 获取椭圆曲线
func (e *ECCSigner) getCurve() elliptic.Curve {
	switch e.config.Curve {
	case CurveP224:
		return elliptic.P224()
	case CurveP256:
		return elliptic.P256()
	case CurveP384:
		return elliptic.P384()
	case CurveP521:
		return elliptic.P521()
	default:
		return elliptic.P256()
	}
}

// GenerateKeyPair 生成 ECC 密钥对
func (e *ECCSigner) GenerateKeyPair() error {
	privateKey, err := ecdsa.GenerateKey(e.getCurve(), rand.Reader)
	if err != nil {
		return fmt.Errorf("生成密钥对失败: %w", err)
	}

	e.privateKey = privateKey
	e.publicKey = &privateKey.PublicKey
	return nil
}

// getHash 计算哈希值
func (e *ECCSigner) getHash(data []byte) ([]byte, error) {
	switch e.config.HashAlg {
	case HashSHA256:
		hash := sha256.Sum256(data)
		return hash[:], nil
	case HashSHA384:
		hash := sha512.Sum384(data)
		return hash[:], nil
	case HashSHA512:
		hash := sha512.Sum512(data)
		return hash[:], nil
	default:
		hash := sha256.Sum256(data)
		return hash[:], nil
	}
}

// Sign 签名
func (e *ECCSigner) Sign(message string) (*big.Int, *big.Int, error) {
	if e.privateKey == nil {
		return nil, nil, errors.New("私钥未设置，请先调用 GenerateKeyPair()")
	}

	hashed, err := e.getHash([]byte(message))
	if err != nil {
		return nil, nil, fmt.Errorf("计算哈希失败: %w", err)
	}

	r, s, err := ecdsa.Sign(rand.Reader, e.privateKey, hashed)
	if err != nil {
		return nil, nil, fmt.Errorf("签名失败: %w", err)
	}

	return r, s, nil
}

// SignHex 签名并返回十六进制字符串
func (e *ECCSigner) SignHex(message string) (string, string, error) {
	r, s, err := e.Sign(message)
	if err != nil {
		return "", "", err
	}

	return r.Text(16), s.Text(16), nil
}

// SignBase64 签名并返回 Base64 字符串
func (e *ECCSigner) SignBase64(message string) (string, string, error) {
	r, s, err := e.Sign(message)
	if err != nil {
		return "", "", err
	}

	return base64.StdEncoding.EncodeToString(r.Bytes()), base64.StdEncoding.EncodeToString(s.Bytes()), nil
}

// SignConcat 签名并返回拼接的签名（r + s）
func (e *ECCSigner) SignConcat(message string) (string, error) {
	r, s, err := e.Sign(message)
	if err != nil {
		return "", err
	}

	// 拼接 r 和 s
	signature := make([]byte, len(r.Bytes())+len(s.Bytes()))
	copy(signature, r.Bytes())
	copy(signature[len(r.Bytes()):], s.Bytes())

	return hex.EncodeToString(signature), nil
}

// Verify 验证签名
func (e *ECCSigner) Verify(message string, r, s *big.Int) bool {
	if e.publicKey == nil {
		return false
	}

	hashed, err := e.getHash([]byte(message))
	if err != nil {
		return false
	}

	return ecdsa.Verify(e.publicKey, hashed, r, s)
}

// VerifyHex 验证签名（十六进制格式）
func (e *ECCSigner) VerifyHex(message, rHex, sHex string) bool {
	r, success := new(big.Int).SetString(rHex, 16)
	if !success {
		return false
	}

	s, success := new(big.Int).SetString(sHex, 16)
	if !success {
		return false
	}

	return e.Verify(message, r, s)
}

// VerifyBase64 验证签名（Base64 格式）
func (e *ECCSigner) VerifyBase64(message, rBase64, sBase64 string) bool {
	rBytes, err := base64.StdEncoding.DecodeString(rBase64)
	if err != nil {
		return false
	}

	sBytes, err := base64.StdEncoding.DecodeString(sBase64)
	if err != nil {
		return false
	}

	r := new(big.Int).SetBytes(rBytes)
	s := new(big.Int).SetBytes(sBytes)

	return e.Verify(message, r, s)
}

// VerifyConcat 验证拼接的签名（r + s）
func (e *ECCSigner) VerifyConcat(message, signatureHex string) bool {
	if e.publicKey == nil {
		return false
	}

	signature, err := hex.DecodeString(signatureHex)
	if err != nil {
		return false
	}

	hashed, err := e.getHash([]byte(message))
	if err != nil {
		return false
	}

	// 计算签名长度（r 和 s 长度）
	curve := e.getCurve()
	curveOrder := curve.Params().P
	byteLen := (curveOrder.BitLen() + 7) / 8

	if len(signature) != byteLen*2 {
		return false
	}

	r := new(big.Int).SetBytes(signature[:byteLen])
	s := new(big.Int).SetBytes(signature[byteLen:])

	return ecdsa.Verify(e.publicKey, hashed, r, s)
}

// GetPrivateKey 获取私钥
func (e *ECCSigner) GetPrivateKey() *ecdsa.PrivateKey {
	return e.privateKey
}

// GetPublicKey 获取公钥
func (e *ECCSigner) GetPublicKey() *ecdsa.PublicKey {
	return e.publicKey
}

// SetPrivateKey 设置私钥
func (e *ECCSigner) SetPrivateKey(privateKey *ecdsa.PrivateKey) {
	e.privateKey = privateKey
	e.publicKey = &privateKey.PublicKey
}

// SetPublicKey 设置公钥
func (e *ECCSigner) SetPublicKey(publicKey *ecdsa.PublicKey) {
	e.publicKey = publicKey
}

// GetPrivateKeyPEM 获取私钥 PEM 格式
func (e *ECCSigner) GetPrivateKeyPEM() (string, error) {
	if e.privateKey == nil {
		return "", errors.New("私钥未生成")
	}

	keyBytes, err := x509.MarshalECPrivateKey(e.privateKey)
	if err != nil {
		return "", fmt.Errorf("序列化私钥失败: %w", err)
	}

	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	return string(privateKeyPEM), nil
}

// GetPublicKeyPEM 获取公钥 PEM 格式
func (e *ECCSigner) GetPublicKeyPEM() (string, error) {
	if e.publicKey == nil {
		return "", errors.New("公钥未生成")
	}

	keyBytes, err := x509.MarshalPKIXPublicKey(e.publicKey)
	if err != nil {
		return "", fmt.Errorf("序列化公钥失败: %w", err)
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: keyBytes,
	})

	return string(publicKeyPEM), nil
}

// GetPublicKeyHex 获取公钥十六进制格式
func (e *ECCSigner) GetPublicKeyHex() string {
	if e.publicKey == nil {
		return ""
	}

	x := e.publicKey.X.Bytes()
	y := e.publicKey.Y.Bytes()

	// 拼接 x 和 y，使用未压缩格式
	publicKey := make([]byte, 1+len(x)+len(y))
	publicKey[0] = 0x04 // 未压缩格式标识
	copy(publicKey[1:], x)
	copy(publicKey[1+len(x):], y)

	return hex.EncodeToString(publicKey)
}

// GetPublicKeyBase64 获取公钥 Base64 格式
func (e *ECCSigner) GetPublicKeyBase64() string {
	if e.publicKey == nil {
		return ""
	}

	x := e.publicKey.X.Bytes()
	y := e.publicKey.Y.Bytes()

	// 拼接 x 和 y，使用未压缩格式
	publicKey := make([]byte, 1+len(x)+len(y))
	publicKey[0] = 0x04
	copy(publicKey[1:], x)
	copy(publicKey[1+len(x):], y)

	return base64.StdEncoding.EncodeToString(publicKey)
}

// SavePrivateKeyToFile 保存私钥到文件
func (e *ECCSigner) SavePrivateKeyToFile(filename string) error {
	pemData, err := e.GetPrivateKeyPEM()
	if err != nil {
		return err
	}

	return os.WriteFile(filename, []byte(pemData), 0600)
}

// SavePublicKeyToFile 保存公钥到文件
func (e *ECCSigner) SavePublicKeyToFile(filename string) error {
	pemData, err := e.GetPublicKeyPEM()
	if err != nil {
		return err
	}

	return os.WriteFile(filename, []byte(pemData), 0644)
}

// LoadPrivateKeyFromFile 从文件加载私钥
func (e *ECCSigner) LoadPrivateKeyFromFile(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("读取文件失败: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("解析 PEM 格式失败")
	}

	privateKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析私钥失败: %w", err)
	}

	e.privateKey = privateKey
	e.publicKey = &privateKey.PublicKey
	return nil
}

// LoadPublicKeyFromFile 从文件加载公钥
func (e *ECCSigner) LoadPublicKeyFromFile(filename string) error {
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

	ecdsaPublicKey := publicKey.(*ecdsa.PublicKey)
	e.publicKey = ecdsaPublicKey
	return nil
}

// SetHashType 设置哈希算法类型
func (e *ECCSigner) SetHashType(hashAlg HashType) {
	e.config.HashAlg = hashAlg
}

// GetHashType 获取当前哈希算法类型
func (e *ECCSigner) GetHashType() HashType {
	return e.config.HashAlg
}

// SetCurveType 设置椭圆曲线类型
func (e *ECCSigner) SetCurveType(curve CurveType) {
	e.config.Curve = curve
}

// GetCurveType 获取当前椭圆曲线类型
func (e *ECCSigner) GetCurveType() CurveType {
	return e.config.Curve
}

// GetKeySize 获取密钥大小（位）
func (e *ECCSigner) GetKeySize() int {
	curve := e.getCurve()
	return curve.Params().BitSize
}
