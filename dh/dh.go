package dh

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
)

// CurveType 椭圆曲线类型
type CurveType string

const (
	CurveP256 CurveType = "P256"
	CurveP384 CurveType = "P384"
	CurveP521 CurveType = "P521"
)

// DHConfig DH/ECDH 配置
type DHConfig struct {
	KeySize int       // DH 密钥长度（仅用于 DH）
	Curve   CurveType // 椭圆曲线类型（仅用于 ECDH）
	IsECDH  bool      // 是否使用 ECDH
}

// DHKeyExchange DH/ECDH 密钥交换工具
type DHKeyExchange struct {
	config     *DHConfig
	privateKey *ecdh.PrivateKey // ECDH 私钥
	publicKey  *ecdh.PublicKey  // ECDH 公钥
	sharedKey  []byte           // 共享密钥
	dhPrivate  *dhPrivateParams // DH 私钥参数
	dhPublic   *dhPublicParams  // DH 公钥参数
}

// DH 密钥交换（传统）
type dhPrivateParams struct {
	p, g, x *big.Int
}

type dhPublicParams struct {
	p, g, y *big.Int
}

// NewDH 创建 DH 密钥交换实例（传统 DH）
func NewDH(keySize int) *DHKeyExchange {
	if keySize == 0 {
		keySize = 2048 // 默认 2048 位
	}
	return &DHKeyExchange{
		config: &DHConfig{
			KeySize: keySize,
			IsECDH:  false,
		},
	}
}

// NewECDH 创建 ECDH 密钥交换实例（推荐）
func NewECDH(curve CurveType) *DHKeyExchange {
	return &DHKeyExchange{
		config: &DHConfig{
			Curve:  curve,
			IsECDH: true,
		},
	}
}

// getCurve 获取椭圆曲线
func (d *DHKeyExchange) getCurve() elliptic.Curve {
	switch d.config.Curve {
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

// generateDHParams 生成 DH 参数
func (d *DHKeyExchange) generateDHParams() (*dhPrivateParams, *dhPublicParams, error) {
	// 使用标准的安全参数组（简化版本）
	// 实际应用中应该使用 RFC 3526 中定义的标准 DH 参数组
	var p *big.Int

	if d.config.KeySize == 2048 {
		// RFC 3526 2048-bit MODP Group
		p, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
	} else {
		// 对于其他密钥长度，生成随机素数（仅用于演示）
		p, _ = rand.Prime(rand.Reader, d.config.KeySize)
	}

	g := big.NewInt(2) // 生成元

	x, err := rand.Int(rand.Reader, p)
	if err != nil {
		return nil, nil, fmt.Errorf("生成私钥 x 失败: %w", err)
	}

	y := new(big.Int).Exp(g, x, p)

	privateParams := &dhPrivateParams{p: p, g: g, x: x}
	publicParams := &dhPublicParams{p: p, g: g, y: y}

	return privateParams, publicParams, nil
}

// computeSharedKeyDH 计算 DH 共享密钥
func (d *DHKeyExchange) computeSharedKeyDH(privateX *big.Int, peerPublicY *big.Int, p *big.Int) []byte {
	sharedKey := new(big.Int).Exp(peerPublicY, privateX, p)
	return sharedKey.Bytes()
}

// GenerateKeyPair 生成密钥对（DH 或 ECDH）
func (d *DHKeyExchange) GenerateKeyPair() error {
	if d.config.IsECDH {
		return d.generateECDHKeyPair()
	}
	return d.generateDHKeyPair()
}

// generateECDHKeyPair 生成 ECDH 密钥对
func (d *DHKeyExchange) generateECDHKeyPair() error {
	var curve ecdh.Curve

	switch d.config.Curve {
	case CurveP256:
		curve = ecdh.P256()
	case CurveP384:
		curve = ecdh.P384()
	case CurveP521:
		curve = ecdh.P521()
	default:
		curve = ecdh.P256()
	}

	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("生成 ECDH 密钥对失败: %w", err)
	}

	d.privateKey = privateKey
	d.publicKey = privateKey.PublicKey()
	return nil
}

// generateDHKeyPair 生成 DH 密钥对
func (d *DHKeyExchange) generateDHKeyPair() error {
	privateParams, publicParams, err := d.generateDHParams()
	if err != nil {
		return err
	}

	d.dhPrivate = privateParams
	d.dhPublic = publicParams
	return nil
}

// DeriveSharedKey 派生共享密钥（需要对方的公钥）
func (d *DHKeyExchange) DeriveSharedKey(peerPublicKey []byte) ([]byte, error) {
	if d.config.IsECDH {
		return d.deriveECDHSharedKey(peerPublicKey)
	}
	return d.deriveDHSharedKey(peerPublicKey)
}

// deriveECDHSharedKey 派生 ECDH 共享密钥
func (d *DHKeyExchange) deriveECDHSharedKey(peerPublicKeyBytes []byte) ([]byte, error) {
	if d.privateKey == nil {
		return nil, errors.New("私钥未生成，请先调用 GenerateKeyPair()")
	}

	peerPublicKey, err := d.privateKey.Curve().NewPublicKey(peerPublicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("解析对方公钥失败: %w", err)
	}

	sharedKey, err := d.privateKey.ECDH(peerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("派生共享密钥失败: %w", err)
	}

	d.sharedKey = sharedKey
	return sharedKey, nil
}

// deriveDHSharedKey 派生 DH 共享密钥
func (d *DHKeyExchange) deriveDHSharedKey(peerPublicKeyBytes []byte) ([]byte, error) {
	if d.dhPrivate == nil {
		return nil, errors.New("DH 密钥对未生成，请先调用 GenerateKeyPair()")
	}

	// 解析对方公钥（格式：p|g|y 的 base64 编码）
	peerPublicParams, err := d.decodeDHPublicParams(peerPublicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("解析对方公钥失败: %w", err)
	}

	sharedKey := d.computeSharedKeyDH(d.dhPrivate.x, peerPublicParams.y, peerPublicParams.p)
	d.sharedKey = sharedKey
	return sharedKey, nil
}

// GetPublicKey 获取公钥
func (d *DHKeyExchange) GetPublicKey() ([]byte, error) {
	if d.config.IsECDH {
		if d.publicKey == nil {
			return nil, errors.New("公钥未生成，请先调用 GenerateKeyPair()")
		}
		return d.publicKey.Bytes(), nil
	}

	if d.dhPublic == nil {
		return nil, errors.New("DH 公钥未生成，请先调用 GenerateKeyPair()")
	}

	return d.encodeDHPublicParams(d.dhPublic), nil
}

// GetPublicKeyHex 获取公钥（十六进制）
func (d *DHKeyExchange) GetPublicKeyHex() (string, error) {
	publicKey, err := d.GetPublicKey()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", publicKey), nil
}

// GetPublicKeyBase64 获取公钥（Base64）
func (d *DHKeyExchange) GetPublicKeyBase64() (string, error) {
	publicKey, err := d.GetPublicKey()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(publicKey), nil
}

// GetSharedKey 获取共享密钥
func (d *DHKeyExchange) GetSharedKey() []byte {
	return d.sharedKey
}

// GetSharedKeyHex 获取共享密钥（十六进制）
func (d *DHKeyExchange) GetSharedKeyHex() string {
	return fmt.Sprintf("%x", d.sharedKey)
}

// GetSharedKeyBase64 获取共享密钥（Base64）
func (d *DHKeyExchange) GetSharedKeyBase64() string {
	return base64.StdEncoding.EncodeToString(d.sharedKey)
}

// DeriveKeyFromSharedKey 从共享密钥派生对称密钥
func (d *DHKeyExchange) DeriveKeyFromSharedKey(keyLength int) []byte {
	if d.sharedKey == nil {
		return nil
	}

	// 使用 SHA256 派生密钥
	hash := sha256.Sum256(d.sharedKey)

	if keyLength <= 0 || keyLength > len(hash) {
		return hash[:]
	}

	return hash[:keyLength]
}

// encodeDHPublicParams 编码 DH 公钥参数
func (d *DHKeyExchange) encodeDHPublicParams(params *dhPublicParams) []byte {
	pBytes := params.p.Bytes()
	gBytes := params.g.Bytes()
	yBytes := params.y.Bytes()

	// 格式: [p长度(4字节)][p][g长度(4字节)][g][y长度(4字节)][y]
	result := make([]byte, 0, len(pBytes)+len(gBytes)+len(yBytes)+12)

	// 添加 p
	result = append(result, byte(len(pBytes)>>24), byte(len(pBytes)>>16), byte(len(pBytes)>>8), byte(len(pBytes)))
	result = append(result, pBytes...)

	// 添加 g
	result = append(result, byte(len(gBytes)>>24), byte(len(gBytes)>>16), byte(len(gBytes)>>8), byte(len(gBytes)))
	result = append(result, gBytes...)

	// 添加 y
	result = append(result, byte(len(yBytes)>>24), byte(len(yBytes)>>16), byte(len(yBytes)>>8), byte(len(yBytes)))
	result = append(result, yBytes...)

	return result
}

// decodeDHPublicParams 解码 DH 公钥参数
func (d *DHKeyExchange) decodeDHPublicParams(data []byte) (*dhPublicParams, error) {
	if len(data) < 12 {
		return nil, errors.New("公钥数据长度不足")
	}

	offset := 0

	// 解析 p
	pLen := int(data[offset])<<24 | int(data[offset+1])<<16 | int(data[offset+2])<<8 | int(data[offset+3])
	offset += 4
	if offset+pLen > len(data) {
		return nil, errors.New("公钥数据长度不足")
	}
	p := new(big.Int).SetBytes(data[offset : offset+pLen])
	offset += pLen

	// 解析 g
	gLen := int(data[offset])<<24 | int(data[offset+1])<<16 | int(data[offset+2])<<8 | int(data[offset+3])
	offset += 4
	if offset+gLen > len(data) {
		return nil, errors.New("公钥数据长度不足")
	}
	g := new(big.Int).SetBytes(data[offset : offset+gLen])
	offset += gLen

	// 解析 y
	yLen := int(data[offset])<<24 | int(data[offset+1])<<16 | int(data[offset+2])<<8 | int(data[offset+3])
	offset += 4
	if offset+yLen > len(data) {
		return nil, errors.New("公钥数据长度不足")
	}
	y := new(big.Int).SetBytes(data[offset : offset+yLen])

	return &dhPublicParams{p: p, g: g, y: y}, nil
}

// SavePrivateKeyToFile 保存私钥到文件（仅 ECDH）
func (d *DHKeyExchange) SavePrivateKeyToFile(filename string) error {
	if !d.config.IsECDH {
		return errors.New("仅 ECDH 支持保存私钥到文件")
	}

	if d.privateKey == nil {
		return errors.New("私钥未生成")
	}

	// 保存为 PKCS8 格式
	keyBytes, err := x509.MarshalPKCS8PrivateKey(d.privateKey)
	if err != nil {
		return fmt.Errorf("序列化私钥失败: %w", err)
	}

	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyBytes,
	})

	return os.WriteFile(filename, privateKeyPEM, 0600)
}

// SavePublicKeyToFile 保存公钥到文件（仅 ECDH）
func (d *DHKeyExchange) SavePublicKeyToFile(filename string) error {
	if !d.config.IsECDH {
		return errors.New("仅 ECDH 支持保存公钥到文件")
	}

	if d.publicKey == nil {
		return errors.New("公钥未生成")
	}

	keyBytes, err := x509.MarshalPKIXPublicKey(d.publicKey)
	if err != nil {
		return fmt.Errorf("序列化公钥失败: %w", err)
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: keyBytes,
	})

	return os.WriteFile(filename, publicKeyPEM, 0644)
}

// LoadPrivateKeyFromFile 从文件加载私钥（仅 ECDH）
func (d *DHKeyExchange) LoadPrivateKeyFromFile(filename string) error {
	if !d.config.IsECDH {
		return errors.New("仅 ECDH 支持加载私钥文件")
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("读取文件失败: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("解析 PEM 格式失败")
	}

	privateKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析私钥失败: %w", err)
	}

	d.privateKey = privateKey.(*ecdh.PrivateKey)
	d.publicKey = d.privateKey.PublicKey()
	return nil
}

// LoadPublicKeyFromFile 从文件加载公钥（仅 ECDH）
func (d *DHKeyExchange) LoadPublicKeyFromFile(filename string) error {
	if !d.config.IsECDH {
		return errors.New("仅 ECDH 支持加载公钥文件")
	}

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

	d.publicKey = publicKey.(*ecdh.PublicKey)
	return nil
}

// SetPrivateKey 设置私钥（仅 ECDH）
func (d *DHKeyExchange) SetPrivateKey(privateKey *ecdh.PrivateKey) {
	d.privateKey = privateKey
	d.publicKey = privateKey.PublicKey()
}

// SetPublicKey 设置公钥（仅 ECDH）
func (d *DHKeyExchange) SetPublicKey(publicKey *ecdh.PublicKey) {
	d.publicKey = publicKey
}

// GetPrivateKey 获取私钥（仅 ECDH）
func (d *DHKeyExchange) GetPrivateKey() *ecdh.PrivateKey {
	return d.privateKey
}
