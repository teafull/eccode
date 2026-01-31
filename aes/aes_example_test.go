package aes

import (
	"bytes"
	"fmt"
	"testing"
)

func TestAESCipher_GenerateKey(t *testing.T) {
	// 创建 AES 实例（256 位）
	aesCipher := NewAES(256)

	// 生成随机密钥
	key, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	if len(key) != 32 {
		t.Errorf("密钥长度错误: 期望 32 字节, 得到 %d", len(key))
	}

	fmt.Printf("生成的密钥 (Base64): %s\n", aesCipher.GetKeyString())
}

func TestAESCipher_KeyFromString(t *testing.T) {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	password := "my_secret_password"
	key := aesCipher.GenerateKeyFromString(password)

	if len(key) != 32 {
		t.Errorf("密钥长度错误: 期望 32 字节, 得到 %d", len(key))
	}

	fmt.Printf("从字符串生成的密钥 (Base64): %s\n", aesCipher.GetKeyString())
}

func TestAES_GCM_Encryption(t *testing.T) {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	// 生成密钥
	_, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	plaintext := "Hello, AES GCM 加密测试!"

	// 使用 GCM 模式加密（推荐）
	ciphertext, err := aesCipher.EncryptWithGCM(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	fmt.Printf("加密结果 (GCM): %s\n", ciphertext)

	// 使用 GCM 模式解密
	decrypted, err := aesCipher.DecryptWithGCM(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}
	fmt.Printf("解密结果 (GCM): %s\n", decrypted)
}

func TestAES_CBC_Encryption(t *testing.T) {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	// 生成密钥
	_, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	plaintext := "Hello, AES CBC 加密测试!"

	// 使用 CBC 模式加密
	ciphertext, err := aesCipher.EncryptWithCBC(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	fmt.Printf("加密结果 (CBC): %s\n", ciphertext)

	// 使用 CBC 模式解密
	decrypted, err := aesCipher.DecryptWithCBC(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}
	fmt.Printf("解密结果 (CBC): %s\n", decrypted)
}

func TestAES_CFB_Encryption(t *testing.T) {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	// 生成密钥
	_, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	plaintext := "Hello, AES CFB 加密测试!"

	// 使用 CFB 模式加密
	ciphertext, err := aesCipher.EncryptWithCFB(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// 使用 CFB 模式解密
	decrypted, err := aesCipher.DecryptWithCFB(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}
	fmt.Println("CFB 模式加密解密测试成功")
}

func TestAES_CTR_Encryption(t *testing.T) {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	// 生成密钥
	_, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	plaintext := "Hello, AES CTR 加密测试!"

	// 使用 CTR 模式加密
	ciphertext, err := aesCipher.EncryptWithCTR(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// 使用 CTR 模式解密
	decrypted, err := aesCipher.DecryptWithCTR(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}
	fmt.Println("CTR 模式加密解密测试成功")
}

func TestAES_ECB_Encryption(t *testing.T) {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	// 生成密钥
	_, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	plaintext := "Hello, AES ECB 加密测试! ECB 不推荐使用"

	// 使用 ECB 模式加密
	ciphertext, err := aesCipher.EncryptWithECB(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// 使用 ECB 模式解密
	decrypted, err := aesCipher.DecryptWithECB(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}
	fmt.Println("ECB 模式加密解密测试成功（注意：ECB 模式不安全，不推荐使用）")
}

func TestAES_WithFixedKey(t *testing.T) {
	// 使用固定密钥创建 AES 实例
	key := []byte("1234567890123456") // 16 字节 = AES-128
	aesCipher, err := NewAESWithKey(key)
	if err != nil {
		t.Fatalf("创建 AES 实例失败: %v", err)
	}

	plaintext := "使用固定密钥加密"

	// 使用 GCM 模式加密
	ciphertext, err := aesCipher.EncryptWithGCM(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// 使用 GCM 模式解密
	decrypted, err := aesCipher.DecryptWithGCM(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}
	fmt.Println("使用固定密钥测试成功")
}

func TestAES_SetKey(t *testing.T) {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	// 设置密钥（32 字节 = AES-256）
	key := []byte("12345678901234567890123456789012")
	err := aesCipher.SetKey(key)
	if err != nil {
		t.Fatalf("设置密钥失败: %v", err)
	}

	plaintext := "使用 SetKey 方法"

	ciphertext, err := aesCipher.EncryptWithGCM(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	decrypted, err := aesCipher.DecryptWithGCM(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}
	fmt.Println("SetKey 方法测试成功")
}

func TestAES_AES128(t *testing.T) {
	// 测试 AES-128
	aesCipher := NewAES(128)
	key, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	if len(key) != 16 {
		t.Errorf("AES-128 密钥长度错误")
	}

	plaintext := "AES-128 测试"
	ciphertext, _ := aesCipher.EncryptWithGCM(plaintext)
	decrypted, _ := aesCipher.DecryptWithGCM(ciphertext)

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}
	fmt.Println("AES-128 测试成功")
}

func TestAES_AES192(t *testing.T) {
	// 测试 AES-192
	aesCipher := NewAES(192)
	key, err := aesCipher.GenerateKey()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}

	if len(key) != 24 {
		t.Errorf("AES-192 密钥长度错误")
	}

	plaintext := "AES-192 测试"
	ciphertext, _ := aesCipher.EncryptWithGCM(plaintext)
	decrypted, _ := aesCipher.DecryptWithGCM(ciphertext)

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}
	fmt.Println("AES-192 测试成功")
}

func TestAES_LargeData(t *testing.T) {
	// 测试大数据加密
	aesCipher := NewAES(256)
	aesCipher.GenerateKey()

	// 生成大文本（超过 1KB）
	var largeText bytes.Buffer
	for i := 0; i < 100; i++ {
		largeText.WriteString("这是一段较长的测试文本，用于测试大数据量的加密和解密。")
	}
	plaintext := largeText.String()

	ciphertext, err := aesCipher.EncryptWithGCM(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	decrypted, err := aesCipher.DecryptWithGCM(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("大数据解密结果不匹配")
	}
	fmt.Println("大数据加密解密测试成功")
}

func TestAES_DifferentKeys(t *testing.T) {
	// 创建两个不同的 AES 实例
	aesCipher1 := NewAES(256)
	aesCipher1.GenerateKey()

	aesCipher2 := NewAES(256)
	aesCipher2.GenerateKey()

	plaintext := "测试不同密钥"

	// 使用第一个密钥加密
	ciphertext, _ := aesCipher1.EncryptWithGCM(plaintext)

	// 尝试用第二个密钥解密（应该失败）
	_, err := aesCipher2.DecryptWithGCM(ciphertext)
	if err == nil {
		t.Error("使用不同密钥解密应该失败但成功了")
	}
	fmt.Println("不同密钥测试成功")
}

func TestAES_UTF8(t *testing.T) {
	// 测试 UTF-8 编码（包含中文）
	aesCipher := NewAES(256)
	aesCipher.GenerateKey()

	plaintext := "你好，AES 加密！🔐 中文、Emoji 和特殊符号：@#$%^&*()"

	ciphertext, err := aesCipher.EncryptWithGCM(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	decrypted, err := aesCipher.DecryptWithGCM(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("UTF-8 解密结果不匹配")
	}
	fmt.Println("UTF-8 编码测试成功")
}

// ExampleAESCipher 展示基本用法
func ExampleAESCipher() {
	// 创建 AES 实例（256 位）
	aesCipher := NewAES(256)

	// 生成随机密钥
	aesCipher.GenerateKey()

	// 使用 GCM 模式加密（推荐）
	message := "Hello, AES!"
	encrypted, _ := aesCipher.EncryptWithGCM(message)

	// 使用 GCM 模式解密
	decrypted, _ := aesCipher.DecryptWithGCM(encrypted)

	fmt.Println(decrypted)
	// Output: Hello, AES!
}

// ExampleAESCipher_keyFromString 展示从字符串生成密钥
func ExampleAESCipher_keyFromString() {
	// 创建 AES 实例
	aesCipher := NewAES(256)

	// 从字符串密码生成密钥
	aesCipher.GenerateKeyFromString("my_password")

	// 加密
	message := "加密测试"
	encrypted, _ := aesCipher.EncryptWithGCM(message)

	// 解密
	decrypted, _ := aesCipher.DecryptWithGCM(encrypted)

	fmt.Println(decrypted)
	// Output: 加密测试
}
