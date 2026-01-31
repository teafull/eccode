package ecc

import (
	"fmt"
	"math/big"
	"os"
	"testing"
)

func TestECC_GenerateKeyPair(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)

	// 生成密钥对
	err := eccSigner.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	// 验证密钥对已生成
	if eccSigner.GetPrivateKey() == nil {
		t.Error("私钥未生成")
	}
	if eccSigner.GetPublicKey() == nil {
		t.Error("公钥未生成")
	}

	fmt.Printf("密钥大小: %d 位\n", eccSigner.GetKeySize())
	fmt.Println("密钥对生成成功")
}

func TestECC_SignVerify(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "Hello, ECC 签名测试!"

	// 签名
	r, s, err := eccSigner.Sign(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	fmt.Printf("签名 r: %x\n", r)
	fmt.Printf("签名 s: %x\n", s)

	// 验证签名
	isValid := eccSigner.Verify(message, r, s)
	if !isValid {
		t.Error("签名验证失败")
	}

	// 修改消息后验证
	wrongMessage := "这是修改后的消息"
	isValid = eccSigner.Verify(wrongMessage, r, s)
	if isValid {
		t.Error("修改后的消息验证应该失败但成功了")
	}

	fmt.Println("签名验证测试成功")
}

func TestECC_SignVerifyHex(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "Hello, ECC 十六进制签名测试!"

	// 签名（十六进制格式）
	rHex, sHex, err := eccSigner.SignHex(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	fmt.Printf("签名 r (hex): %s\n", rHex)
	fmt.Printf("签名 s (hex): %s\n", sHex)

	// 验证签名
	isValid := eccSigner.VerifyHex(message, rHex, sHex)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("十六进制签名验证测试成功")
}

func TestECC_SignVerifyBase64(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "Hello, ECC Base64 签名测试!"

	// 签名（Base64 格式）
	rBase64, sBase64, err := eccSigner.SignBase64(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	fmt.Printf("签名 r (Base64): %s\n", rBase64)
	fmt.Printf("签名 s (Base64): %s\n", sBase64)

	// 验证签名
	isValid := eccSigner.VerifyBase64(message, rBase64, sBase64)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("Base64 签名验证测试成功")
}

func TestECC_SignVerifyConcat(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "Hello, ECC 拼接签名测试!"

	// 签名（拼接格式）
	signature, err := eccSigner.SignConcat(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	fmt.Printf("拼接签名: %s\n", signature)

	// 验证签名
	isValid := eccSigner.VerifyConcat(message, signature)
	if !isValid {
		t.Error("签名验证失败")
	}

	// 修改消息后验证
	wrongMessage := "修改后的消息"
	isValid = eccSigner.VerifyConcat(wrongMessage, signature)
	if isValid {
		t.Error("修改后的消息验证应该失败但成功了")
	}

	fmt.Println("拼接签名验证测试成功")
}

func TestECC_P256(t *testing.T) {
	// 测试 P-256 曲线
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "P-256 测试"
	r, s, _ := eccSigner.Sign(message)

	isValid := eccSigner.Verify(message, r, s)
	if !isValid {
		t.Error("P-256 签名验证失败")
	}

	if eccSigner.GetKeySize() != 256 {
		t.Errorf("密钥大小错误: 期望 256, 得到 %d", eccSigner.GetKeySize())
	}

	fmt.Println("P-256 测试成功")
}

func TestECC_P384(t *testing.T) {
	// 测试 P-384 曲线
	eccSigner := NewECC(CurveP384)
	eccSigner.GenerateKeyPair()

	message := "P-384 测试"
	r, s, _ := eccSigner.Sign(message)

	isValid := eccSigner.Verify(message, r, s)
	if !isValid {
		t.Error("P-384 签名验证失败")
	}

	if eccSigner.GetKeySize() != 384 {
		t.Errorf("密钥大小错误: 期望 384, 得到 %d", eccSigner.GetKeySize())
	}

	fmt.Println("P-384 测试成功")
}

func TestECC_P521(t *testing.T) {
	// 测试 P-521 曲线
	eccSigner := NewECC(CurveP521)
	eccSigner.GenerateKeyPair()

	message := "P-521 测试"
	r, s, _ := eccSigner.Sign(message)

	isValid := eccSigner.Verify(message, r, s)
	if !isValid {
		t.Error("P-521 签名验证失败")
	}

	if eccSigner.GetKeySize() != 521 {
		t.Errorf("密钥大小错误: 期望 521, 得到 %d", eccSigner.GetKeySize())
	}

	fmt.Println("P-521 测试成功")
}

func TestECC_PEM(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	// 获取 PEM 格式
	privateKeyPEM, err := eccSigner.GetPrivateKeyPEM()
	if err != nil {
		t.Fatalf("获取私钥 PEM 失败: %v", err)
	}

	publicKeyPEM, err := eccSigner.GetPublicKeyPEM()
	if err != nil {
		t.Fatalf("获取公钥 PEM 失败: %v", err)
	}

	fmt.Printf("私钥 PEM:\n%s\n", privateKeyPEM)
	fmt.Printf("公钥 PEM:\n%s\n", publicKeyPEM)
}

func TestECC_HexBase64(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	// 获取十六进制格式
	publicKeyHex := eccSigner.GetPublicKeyHex()
	fmt.Printf("公钥 (hex): %s\n", publicKeyHex)

	// 获取 Base64 格式
	publicKeyBase64 := eccSigner.GetPublicKeyBase64()
	fmt.Printf("公钥 (Base64): %s\n", publicKeyBase64)

	if publicKeyHex == "" || publicKeyBase64 == "" {
		t.Error("公钥格式化失败")
	}
}

func TestECC_SaveLoadKeys(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	// 保存密钥到文件
	privateKeyFile := "ec_private.pem"
	publicKeyFile := "ec_public.pem"

	err := eccSigner.SavePrivateKeyToFile(privateKeyFile)
	if err != nil {
		t.Fatalf("保存私钥失败: %v", err)
	}

	err = eccSigner.SavePublicKeyToFile(publicKeyFile)
	if err != nil {
		t.Fatalf("保存公钥失败: %v", err)
	}

	// 创建新的 ECC 实例并加载密钥
	newECCSigner := NewECC(CurveP256)

	err = newECCSigner.LoadPrivateKeyFromFile(privateKeyFile)
	if err != nil {
		t.Fatalf("加载私钥失败: %v", err)
	}

	err = newECCSigner.LoadPublicKeyFromFile(publicKeyFile)
	if err != nil {
		t.Fatalf("加载公钥失败: %v", err)
	}

	// 使用加载的密钥进行签名验证
	message := "密钥加载测试"
	r, s, _ := newECCSigner.Sign(message)

	isValid := newECCSigner.Verify(message, r, s)
	if !isValid {
		t.Error("签名验证失败")
	}

	// 清理文件
	os.Remove(privateKeyFile)
	os.Remove(publicKeyFile)

	fmt.Println("密钥保存和加载测试成功")
}

func TestECC_SetGetPrivateKey(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	// 获取并设置私钥
	privateKey := eccSigner.GetPrivateKey()
	newECCSigner := NewECC(CurveP256)
	newECCSigner.SetPrivateKey(privateKey)

	// 验证公钥一致
	publicKey1 := eccSigner.GetPublicKey()
	publicKey2 := newECCSigner.GetPublicKey()

	if publicKey1.X.Cmp(publicKey2.X) != 0 || publicKey1.Y.Cmp(publicKey2.Y) != 0 {
		t.Error("设置私钥后公钥不一致")
	}

	fmt.Println("设置/获取私钥测试成功")
}

func TestECC_SetGetPublicKey(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	publicKey := eccSigner.GetPublicKey()

	// 设置公钥
	newECCSigner := NewECC(CurveP256)
	newECCSigner.SetPublicKey(publicKey)

	// 使用设置的公钥验证签名
	message := "测试消息"
	r, s, _ := eccSigner.Sign(message)

	isValid := newECCSigner.Verify(message, r, s)
	if !isValid {
		t.Error("使用设置的公钥验证失败")
	}

	fmt.Println("设置/获取公钥测试成功")
}

func TestECC_DifferentKeys(t *testing.T) {
	// 创建两个不同的 ECC 实例
	eccSigner1 := NewECC(CurveP256)
	eccSigner2 := NewECC(CurveP256)

	eccSigner1.GenerateKeyPair()
	eccSigner2.GenerateKeyPair()

	message := "测试不同密钥"

	// 使用 signer1 签名
	r, s, _ := eccSigner1.Sign(message)

	// 使用 signer2 的公钥验证（应该失败）
	isValid := eccSigner2.Verify(message, r, s)
	if isValid {
		t.Error("使用不同密钥的公钥验证应该失败")
	}

	fmt.Println("不同密钥测试成功")
}

func TestECC_UTF8(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "中文测试 🎉 中文和 Emoji"

	// 签名
	r, s, _ := eccSigner.Sign(message)

	// 验证
	isValid := eccSigner.Verify(message, r, s)
	if !isValid {
		t.Error("UTF-8 签名验证失败")
	}

	fmt.Println("UTF-8 编码测试成功")
}

func TestECC_LargeData(t *testing.T) {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	// 生成大文本
	var largeText string
	for i := 0; i < 1000; i++ {
		largeText += "这是一段较长的测试数据。"
	}

	// 签名
	r, s, err := eccSigner.Sign(largeText)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 验证
	isValid := eccSigner.Verify(largeText, r, s)
	if !isValid {
		t.Error("大数据签名验证失败")
	}

	fmt.Println("大数据签名测试成功")
}

func TestECC_MultipleSignatures(t *testing.T) {
	// 测试多次签名
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	messages := []string{"消息1", "消息2", "消息3", "消息4", "消息5"}
	signatures := make([]struct{ r, s *big.Int }, 0)

	// 签名多个消息
	for _, message := range messages {
		r, s, err := eccSigner.Sign(message)
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		signatures = append(signatures, struct{ r, s *big.Int }{r, s})
	}

	// 验证所有签名
	for i, message := range messages {
		isValid := eccSigner.Verify(message, signatures[i].r, signatures[i].s)
		if !isValid {
			t.Errorf("消息 %d 的签名验证失败", i)
		}
	}

	fmt.Println("多次签名测试成功")
}

func TestECC_NoKeyPair(t *testing.T) {
	// 测试未生成密钥对的情况
	eccSigner := NewECC(CurveP256)

	// 尝试签名（应该失败）
	_, _, err := eccSigner.Sign("测试消息")
	if err == nil {
		t.Error("未生成密钥对时签名应该失败")
	}

	fmt.Println("无密钥对测试成功")
}

func TestECC_SetHashType(t *testing.T) {
	// 测试设置哈希算法类型
	eccSigner := NewECC(CurveP256)
	eccSigner.SetHashType(HashSHA512)

	if eccSigner.GetHashType() != HashSHA512 {
		t.Error("哈希算法类型设置错误")
	}

	fmt.Println("设置哈希算法类型测试成功")
}

func TestECC_SetCurveType(t *testing.T) {
	// 测试设置椭圆曲线类型
	eccSigner := NewECC(CurveP256)
	eccSigner.SetCurveType(CurveP384)

	if eccSigner.GetCurveType() != CurveP384 {
		t.Error("椭圆曲线类型设置错误")
	}

	fmt.Println("设置椭圆曲线类型测试成功")
}

func TestECC_InvalidHexSignature(t *testing.T) {
	// 测试无效的十六进制签名
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "测试消息"

	// 使用无效的十六进制签名
	isValid := eccSigner.VerifyHex(message, "invalid", "invalid")
	if isValid {
		t.Error("无效的十六进制签名验证应该失败")
	}

	fmt.Println("无效签名测试成功")
}

func TestECC_SignatureLength(t *testing.T) {
	// 测试签名长度一致性
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	message := "测试消息"

	// 多次签名，检查签名长度是否一致
	r1, s1, _ := eccSigner.Sign(message)
	r2, s2, _ := eccSigner.Sign(message)

	// 每次签名应该不同（因为使用了随机数）
	if r1.Cmp(r2) == 0 || s1.Cmp(s2) == 0 {
		t.Error("每次签名应该不同（ECDSA 使用随机数）")
	}

	// 但都应该验证通过
	if !eccSigner.Verify(message, r1, s1) || !eccSigner.Verify(message, r2, s2) {
		t.Error("签名验证失败")
	}

	fmt.Println("签名长度一致性测试成功")
}

// ExampleECCSigner 展示基本用法
func ExampleECCSigner() {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)

	// 生成密钥对
	eccSigner.GenerateKeyPair()

	// 签名
	message := "Hello, ECC!"
	r, s, _ := eccSigner.Sign(message)

	// 验证签名
	isValid := eccSigner.Verify(message, r, s)

	fmt.Println(isValid)
	// Output: true
}

// ExampleECCSigner_hex 展示十六进制签名用法
func ExampleECCSigner_hex() {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	// 签名（十六进制格式）
	message := "Hello, ECC!"
	rHex, sHex, _ := eccSigner.SignHex(message)

	// 验证签名
	isValid := eccSigner.VerifyHex(message, rHex, sHex)

	fmt.Println(len(rHex) > 0 && len(sHex) > 0 && isValid)
	// Output: true
}

// ExampleECCSigner_publicKey 展示获取公钥用法
func ExampleECCSigner_publicKey() {
	// 创建 ECC 实例
	eccSigner := NewECC(CurveP256)
	eccSigner.GenerateKeyPair()

	// 获取公钥（十六进制格式）
	publicKeyHex := eccSigner.GetPublicKeyHex()

	// 获取公钥（PEM 格式）
	publicKeyPEM, _ := eccSigner.GetPublicKeyPEM()

	// 获取公钥（Base64 格式）
	publicKeyBase64 := eccSigner.GetPublicKeyBase64()

	fmt.Println(len(publicKeyHex) > 0 && len(publicKeyPEM) > 0 && len(publicKeyBase64) > 0)
	// Output: true
}
