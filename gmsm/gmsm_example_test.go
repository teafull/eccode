package gmsm

import (
	"fmt"
	"os"
	"testing"
)

func TestSM4_GenerateKey(t *testing.T) {
	sm4Cipher := NewSM4WithPassword("test_password")

	// SM4 密钥固定为 16 字节
	key := sm4Cipher.GetKey()
	if len(key) != 16 {
		t.Errorf("SM4 密钥长度错误: 期望 16, 得到 %d", len(key))
	}

	fmt.Printf("SM4 密钥长度: %d 字节\n", len(key))
}

func TestSM4_CBC(t *testing.T) {
	sm4Cipher := NewSM4WithPassword("test_password_key_1")

	plaintext := "Hello, SM4 CBC 加密测试!"

	// CBC 模式加密
	ciphertext, err := sm4Cipher.EncryptCBC(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	fmt.Printf("SM4 CBC 加密结果: %s\n", ciphertext)

	// CBC 模式解密
	decrypted, err := sm4Cipher.DecryptCBC(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}

	fmt.Printf("SM4 CBC 解密结果: %s\n", decrypted)
}

func TestSM4_ECB(t *testing.T) {
	sm4Cipher := NewSM4WithPassword("test_password_key_1")

	plaintext := "Hello, SM4 ECB 加密测试!"

	// ECB 模式加密
	ciphertext, err := sm4Cipher.EncryptECB(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// ECB 模式解密
	decrypted, err := sm4Cipher.DecryptECB(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}

	fmt.Println("SM4 ECB 模式测试成功")
}

func TestSM4_CFB(t *testing.T) {
	sm4Cipher := NewSM4WithPassword("test_password_key_1")

	plaintext := "Hello, SM4 CFB 加密测试!"

	// CFB 模式加密
	ciphertext, err := sm4Cipher.EncryptCFB(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// CFB 模式解密
	decrypted, err := sm4Cipher.DecryptCFB(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}

	fmt.Println("SM4 CFB 模式测试成功")
}

func TestSM4_CTR(t *testing.T) {
	sm4Cipher := NewSM4WithPassword("test_password_key_1")

	plaintext := "Hello, SM4 CTR 加密测试!"

	// CTR 模式加密
	ciphertext, err := sm4Cipher.EncryptCTR(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// CTR 模式解密
	decrypted, err := sm4Cipher.DecryptCTR(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}

	fmt.Println("SM4 CTR 模式测试成功")
}

func TestSM2_GenerateKeyPair(t *testing.T) {
	sm2Cipher := NewSM2()

	// 生成密钥对
	err := sm2Cipher.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	// 验证密钥对已生成
	if sm2Cipher.GetPrivateKey() == nil {
		t.Error("私钥未生成")
	}
	if sm2Cipher.GetPublicKey() == nil {
		t.Error("公钥未生成")
	}

	fmt.Println("SM2 密钥对生成成功")
}

func TestSM2_SignVerify(t *testing.T) {
	sm2Cipher := NewSM2()
	sm2Cipher.GenerateKeyPair()

	message := "Hello, SM2 签名测试!"

	// 签名
	r, s, err := sm2Cipher.Sign(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	fmt.Printf("SM2 签名 r: %x\n", r)
	fmt.Printf("SM2 签名 s: %x\n", s)

	// 验证签名
	isValid := sm2Cipher.Verify(message, r, s)
	if !isValid {
		t.Error("签名验证失败")
	}

	// 修改消息后验证
	wrongMessage := "修改后的消息"
	isValid = sm2Cipher.Verify(wrongMessage, r, s)
	if isValid {
		t.Error("修改后的消息验证应该失败")
	}

	fmt.Println("SM2 签名验证测试成功")
}

func TestSM2_SignVerifyHex(t *testing.T) {
	sm2Cipher := NewSM2()
	sm2Cipher.GenerateKeyPair()

	message := "Hello, SM2 十六进制签名测试!"

	// 签名（十六进制格式）
	rHex, sHex, err := sm2Cipher.SignHex(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	fmt.Printf("SM2 签名 r (hex): %s\n", rHex)
	fmt.Printf("SM2 签名 s (hex): %s\n", sHex)

	// 验证签名
	isValid := sm2Cipher.VerifyHex(message, rHex, sHex)
	if !isValid {
		t.Error("签名验证失败")
	}

	fmt.Println("SM2 十六进制签名验证测试成功")
}

func TestSM2_EncryptDecrypt(t *testing.T) {
	sm2Cipher := NewSM2()
	sm2Cipher.GenerateKeyPair()

	plaintext := "Hello, SM2 加密测试!"

	// 加密
	ciphertext, err := sm2Cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	fmt.Printf("SM2 加密结果: %s\n", ciphertext)

	// 解密
	decrypted, err := sm2Cipher.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}

	fmt.Printf("SM2 解密结果: %s\n", decrypted)
}

func TestSM3_Hash(t *testing.T) {
	sm3Cipher := NewSM3()

	data := "Hello, SM3 哈希测试!"

	// 计算哈希值
	hashHex, err := sm3Cipher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SM3 哈希: %s\n", hashHex)
	fmt.Printf("SM3 哈希长度: %d\n", len(hashHex))

	// SM3 输出 256 位 = 32 字节 = 64 个十六进制字符
	if len(hashHex) != 64 {
		t.Errorf("SM3 哈希长度错误: 期望 64, 得到 %d", len(hashHex))
	}
}

func TestSM3_Base64(t *testing.T) {
	sm3Cipher := NewSM3()

	data := "Hello, SM3 Base64 测试!"

	// 计算 Base64 格式哈希
	hashBase64, err := sm3Cipher.HashStringBase64(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SM3 哈希 (Base64): %s\n", hashBase64)
}

func TestSM3_Incremental(t *testing.T) {
	sm3Cipher := NewSM3()
	incremental := sm3Cipher.NewIncremental()

	// 分批写入数据
	incremental.Write([]byte("Hello, "))
	incremental.Write([]byte("Incremental "))
	incremental.Write([]byte("SM3!"))

	hashHex := incremental.SumHex()

	fmt.Printf("SM3 增量哈希: %s\n", hashHex)

	// 验证与一次性哈希结果一致
	expectedHash, _ := sm3Cipher.HashStringHex("Hello, Incremental SM3!")

	if hashHex != expectedHash {
		t.Error("增量哈希与一次性哈希结果不一致")
	}

	// 测试重置
	incremental.Reset()
	incremental.Write([]byte("Test"))

	hashAfterReset := incremental.SumHex()
	expectedAfterReset, _ := sm3Cipher.HashStringHex("Test")

	if hashAfterReset != expectedAfterReset {
		t.Error("重置后哈希计算错误")
	}

	fmt.Println("SM3 增量哈希测试成功")
}

func TestSM3_Functions(t *testing.T) {
	data := "Hello, SM3 简化函数测试!"

	// SM3Hex
	hash1 := SM3Hex(data)
	fmt.Printf("SM3Hex: %s\n", hash1)

	// SM3Base64
	hash2 := SM3Base64(data)
	fmt.Printf("SM3Base64: %s\n", hash2)

	// SM3
	hash3 := SM3(data)
	fmt.Printf("SM3 字节长度: %d\n", len(hash3))

	if len(hash3) != 32 {
		t.Errorf("SM3 输出长度错误: 期望 32, 得到 %d", len(hash3))
	}
}

func TestSM2_SaveLoadKeys(t *testing.T) {
	sm2Cipher := NewSM2()
	sm2Cipher.GenerateKeyPair()

	// 保存密钥到文件
	privateKeyFile := "sm2_private.pem"
	publicKeyFile := "sm2_public.pem"

	err := sm2Cipher.SavePrivateKeyToFile(privateKeyFile)
	if err != nil {
		t.Fatalf("保存私钥失败: %v", err)
	}

	err = sm2Cipher.SavePublicKeyToFile(publicKeyFile)
	if err != nil {
		t.Fatalf("保存公钥失败: %v", err)
	}

	// 创建新的 SM2 实例并加载密钥
	newSM2Cipher := NewSM2()

	err = newSM2Cipher.LoadPrivateKeyFromFile(privateKeyFile)
	if err != nil {
		t.Fatalf("加载私钥失败: %v", err)
	}

	err = newSM2Cipher.LoadPublicKeyFromFile(publicKeyFile)
	if err != nil {
		t.Fatalf("加载公钥失败: %v", err)
	}

	// 使用加载的密钥进行签名验证
	message := "密钥加载测试"
	r, s, _ := newSM2Cipher.Sign(message)

	isValid := newSM2Cipher.Verify(message, r, s)
	if !isValid {
		t.Error("签名验证失败")
	}

	// 清理文件
	os.Remove(privateKeyFile)
	os.Remove(publicKeyFile)

	fmt.Println("SM2 密钥保存和加载测试成功")
}

func TestSM2_PublicKeyFormats(t *testing.T) {
	sm2Cipher := NewSM2()
	sm2Cipher.GenerateKeyPair()

	// 获取十六进制格式
	publicKeyHex := sm2Cipher.GetPublicKeyHex()
	fmt.Printf("SM2 公钥 (hex): %s\n", publicKeyHex)

	// 获取 Base64 格式
	publicKeyBase64 := sm2Cipher.GetPublicKeyBase64()
	fmt.Printf("SM2 公钥 (Base64): %s\n", publicKeyBase64)

	if publicKeyHex == "" || publicKeyBase64 == "" {
		t.Error("公钥格式化失败")
	}
}

func TestSM4_UTF8(t *testing.T) {
	sm4Cipher := NewSM4WithPassword("test_password_key_1")

	plaintext := "中文测试 🎉 中文和 Emoji"

	// CBC 模式加密
	ciphertext, err := sm4Cipher.EncryptCBC(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// CBC 模式解密
	decrypted, err := sm4Cipher.DecryptCBC(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Error("UTF-8 加解密失败")
	}

	fmt.Println("SM4 UTF-8 编码测试成功")
}

func TestSM2_UTF8(t *testing.T) {
	sm2Cipher := NewSM2()
	sm2Cipher.GenerateKeyPair()

	message := "中文测试 🎉 中文和 Emoji"

	// 签名
	r, s, _ := sm2Cipher.Sign(message)

	// 验证
	isValid := sm2Cipher.Verify(message, r, s)
	if !isValid {
		t.Error("UTF-8 签名验证失败")
	}

	fmt.Println("SM2 UTF-8 编码测试成功")
}

func TestSM3_UTF8(t *testing.T) {
	data := "中文测试 🎉 中文和 Emoji"

	hashHex := SM3Hex(data)

	fmt.Printf("UTF-8 SM3 哈希: %s\n", hashHex)
}

func TestSM4_DifferentKeys(t *testing.T) {
	// 使用不同密钥
	sm4Cipher1 := NewSM4WithPassword("password1________")
	sm4Cipher2 := NewSM4WithPassword("password2________")

	plaintext := "相同数据"

	ciphertext1, _ := sm4Cipher1.EncryptCBC(plaintext)
	ciphertext2, _ := sm4Cipher2.EncryptCBC(plaintext)

	if ciphertext1 == ciphertext2 {
		t.Error("不同密钥产生的密文应该不同")
	}

	fmt.Println("SM4 不同密钥测试成功")
}

func TestSM2_DifferentKeys(t *testing.T) {
	sm2Cipher1 := NewSM2()
	sm2Cipher2 := NewSM2()

	sm2Cipher1.GenerateKeyPair()
	sm2Cipher2.GenerateKeyPair()

	message := "测试消息"

	r1, s1, _ := sm2Cipher1.Sign(message)
	r2, s2, _ := sm2Cipher2.Sign(message)

	if r1.Cmp(r2) == 0 || s1.Cmp(s2) == 0 {
		t.Error("不同密钥产生的签名应该不同")
	}

	fmt.Println("SM2 不同密钥测试成功")
}

func TestSM3_GetHashSize(t *testing.T) {
	sm3Cipher := NewSM3()

	size := sm3Cipher.GetHashSize()

	if size != 32 {
		t.Errorf("SM3 哈希大小错误: 期望 32, 得到 %d", size)
	}

	fmt.Printf("SM3 哈希大小: %d 字节\n", size)
}

// ExampleSM4Cipher 展示 SM4 基本用法
func ExampleSM4Cipher() {
	sm4Cipher := NewSM4WithPassword("test_password_key_1")

	plaintext := "Hello, SM4!"

	encrypted, _ := sm4Cipher.EncryptCBC(plaintext)
	decrypted, _ := sm4Cipher.DecryptCBC(encrypted)

	fmt.Println(len(decrypted) > 0)
	// Output: true
}

// ExampleSM2Cipher 展示 SM2 签名基本用法
func ExampleSM2Cipher() {
	sm2Cipher := NewSM2()
	sm2Cipher.GenerateKeyPair()

	message := "Hello, SM2!"
	r, s, _ := sm2Cipher.Sign(message)

	isValid := sm2Cipher.Verify(message, r, s)

	fmt.Println(isValid)
	// Output: true
}

// ExampleSM3Cipher 展示 SM3 基本用法
func ExampleSM3Cipher() {
	hash := SM3Hex("Hello, SM3!")

	fmt.Println(len(hash))
	// Output: 64
}
