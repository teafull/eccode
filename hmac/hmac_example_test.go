package hmac

import (
	"fmt"
	"testing"
)

func TestHMAC_GenerateKey(t *testing.T) {
	hmacCipher := NewHMAC()

	// 生成随机密钥
	key, err := hmacCipher.GenerateKey(32)
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	if len(key) != 32 {
		t.Errorf("密钥长度错误: 期望 32 字节, 得到 %d", len(key))
	}

	fmt.Printf("生成的密钥 (十六进制): %x\n", key)
}

func TestHMAC_Compute(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "Hello, HMAC!"

	// 计算签名
	signature, err := hmacCipher.Compute(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("签名 (字节): %v\n", signature)
	fmt.Printf("签名长度: %d 字节\n", len(signature))
}

func TestHMAC_ComputeHex(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "Hello, HMAC!"

	// 计算十六进制签名
	signature, err := hmacCipher.ComputeHex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("签名 (十六进制): %s\n", signature)

	// 验证签名
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}
	fmt.Println("签名验证成功")
}

func TestHMAC_ComputeBase64(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "Hello, HMAC!"

	// 计算 Base64 签名
	signature, err := hmacCipher.ComputeBase64(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("签名 (Base64): %s\n", signature)

	// 验证签名
	isValid := hmacCipher.VerifyBase64(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}
	fmt.Println("Base64 签名验证成功")
}

func TestHMAC_Verify(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "Hello, HMAC!"

	// 计算签名
	signature, _ := hmacCipher.Compute(data)

	// 验证正确签名
	isValid := hmacCipher.Verify(data, signature)
	if !isValid {
		t.Error("正确签名验证失败")
	}

	// 验证错误签名
	wrongSignature := []byte{0x01, 0x02, 0x03}
	isValid = hmacCipher.Verify(data, wrongSignature)
	if isValid {
		t.Error("错误签名验证应该失败但成功了")
	}

	fmt.Println("签名验证测试成功")
}

func TestHMAC_SHA256(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "HMAC SHA256 测试"

	// 计算 HMAC-SHA256
	signature, err := hmacCipher.HashSHA256Hex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("HMAC-SHA256: %s\n", signature)

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("HMAC-SHA256 测试成功")
}

func TestHMAC_SHA512(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "HMAC SHA512 测试"

	// 计算 HMAC-SHA512
	signature, err := hmacCipher.HashSHA512Hex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("HMAC-SHA512: %s\n", signature)

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("HMAC-SHA512 测试成功")
}

func TestHMAC_SHA1(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "HMAC SHA1 测试"

	// 计算 HMAC-SHA1
	signature, err := hmacCipher.HashSHA1Hex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("HMAC-SHA1: %s\n", signature)

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("HMAC-SHA1 测试成功")
}

func TestHMAC_MD5(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "HMAC MD5 测试"

	// 计算 HMAC-MD5
	signature, err := hmacCipher.HashMD5Hex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("HMAC-MD5: %s\n", signature)

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("HMAC-MD5 测试成功")
}

func TestHMAC_SHA384(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "HMAC SHA384 测试"

	// 计算 HMAC-SHA384
	signature, err := hmacCipher.HashSHA384Hex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("HMAC-SHA384: %s\n", signature)

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("HMAC-SHA384 测试成功")
}

func TestHMAC_NewHMACWithHash(t *testing.T) {
	// 使用 SHA512 创建 HMAC 实例
	hmacCipher := NewHMACWithHash(HashSHA512)
	hmacCipher.SetKeyFromString("secret_key")

	data := "指定哈希算法测试"

	signature, err := hmacCipher.ComputeHex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	// 验证当前哈希类型
	if hmacCipher.GetHashType() != HashSHA512 {
		t.Error("哈希类型设置错误")
	}

	fmt.Printf("HMAC-SHA512: %s\n", signature)

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("指定哈希算法测试成功")
}

func TestHMAC_ComputeAll(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "计算所有哈希算法"

	// 计算所有支持的哈希算法
	result, err := hmacCipher.ComputeAll(data)
	if err != nil {
		t.Fatalf("计算所有签名失败: %v", err)
	}

	for hashType, signature := range result {
		fmt.Printf("HMAC-%s: %s\n", hashType, signature)
	}

	if len(result) != 6 {
		t.Errorf("结果数量错误: 期望 6, 得到 %d", len(result))
	}

	fmt.Println("计算所有哈希算法测试成功")
}

func TestHMAC_DifferentKeys(t *testing.T) {
	// 使用不同的密钥
	hmacCipher1 := NewHMAC()
	hmacCipher1.SetKeyFromString("key1")

	hmacCipher2 := NewHMAC()
	hmacCipher2.SetKeyFromString("key2")

	data := "相同数据，不同密钥"

	signature1, _ := hmacCipher1.ComputeHex(data)
	signature2, _ := hmacCipher2.ComputeHex(data)

	if signature1 == signature2 {
		t.Error("不同密钥产生的签名应该不同")
	}

	fmt.Printf("密钥1签名: %s\n", signature1)
	fmt.Printf("密钥2签名: %s\n", signature2)
	fmt.Println("不同密钥测试成功")
}

func TestHMAC_DifferentData(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data1 := "数据1"
	data2 := "数据2"

	signature1, _ := hmacCipher.ComputeHex(data1)
	signature2, _ := hmacCipher.ComputeHex(data2)

	if signature1 == signature2 {
		t.Error("不同数据产生的签名应该不同")
	}

	fmt.Println("不同数据测试成功")
}

func TestHMAC_UTF8(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("密钥")

	data := "中文测试 🎉 中文和 Emoji"

	signature, err := hmacCipher.ComputeHex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	fmt.Printf("UTF-8 数据签名: %s\n", signature)

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("UTF-8 数据签名验证失败")
	}

	fmt.Println("UTF-8 编码测试成功")
}

func TestHMAC_SetHashType(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	data := "测试哈希类型切换"

	// SHA256
	hmacCipher.SetHashType(HashSHA256)
	sig256, _ := hmacCipher.ComputeHex(data)
	fmt.Printf("SHA256: %s\n", sig256)

	// SHA512
	hmacCipher.SetHashType(HashSHA512)
	sig512, _ := hmacCipher.ComputeHex(data)
	fmt.Printf("SHA512: %s\n", sig512)

	if sig256 == sig512 {
		t.Error("不同哈希算法产生的签名应该不同")
	}

	fmt.Println("哈希类型切换测试成功")
}

func TestHMAC_EmptyKey(t *testing.T) {
	hmacCipher := NewHMAC()
	data := "未设置密钥"

	// 未设置密钥时应该返回错误
	_, err := hmacCipher.Compute(data)
	if err == nil {
		t.Error("未设置密钥时应该返回错误")
	}

	fmt.Println("空密钥测试成功")
}

func TestHMAC_LargeData(t *testing.T) {
	hmacCipher := NewHMAC()
	hmacCipher.SetKeyFromString("secret_key")

	// 生成大数据
	data := ""
	for i := 0; i < 1000; i++ {
		data += "这是一段较长的测试数据。"
	}

	signature, err := hmacCipher.ComputeHex(data)
	if err != nil {
		t.Fatalf("计算签名失败: %v", err)
	}

	// 验证
	isValid := hmacCipher.VerifyHex(data, signature)
	if !isValid {
		t.Error("大数据签名验证失败")
	}

	fmt.Println("大数据签名测试成功")
}

// ExampleHMACCipher 展示基本用法
func ExampleHMACCipher() {
	// 创建 HMAC 实例（默认使用 SHA256）
	hmacCipher := NewHMAC()

	// 设置密钥
	hmacCipher.SetKeyFromString("secret_key")

	// 计算签名
	signature, _ := hmacCipher.ComputeHex("Hello, HMAC!")

	// 验证签名
	isValid := hmacCipher.VerifyHex("Hello, HMAC!", signature)

	fmt.Println(isValid)
	// Output: true
}

// ExampleHMACCipher_hashType 展示使用不同哈希算法
func ExampleHMACCipher_hashType() {
	// 创建 HMAC 实例（使用 SHA512）
	hmacCipher := NewHMACWithHash(HashSHA512)
	hmacCipher.SetKeyFromString("secret_key")

	// 计算 HMAC-SHA512
	signature, _ := hmacCipher.ComputeHex("Hello, HMAC!")

	// 验证签名长度是 128（SHA512 输出 64 字节，十六进制后是 128 字符）
	fmt.Println(len(signature))
	// Output: 128
}
