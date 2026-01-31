package rsa

import (
	"fmt"
	"os"
	"testing"
)

func TestRSAEncryptionDecryption(t *testing.T) {
	// 创建 RSA 实例（2048 位）
	rsaCipher := NewRSA(2048)

	// 生成密钥对
	err := rsaCipher.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	plaintext := "Hello, RSA 加密测试!"

	// 使用 OAEP 填充加密（推荐）
	ciphertext, err := rsaCipher.EncryptWithOAEP(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	fmt.Printf("加密结果: %s\n", ciphertext)

	// 使用 OAEP 填充解密
	decrypted, err := rsaCipher.DecryptWithOAEP(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配: 期望 %s, 得到 %s", plaintext, decrypted)
	}
	fmt.Printf("解密结果: %s\n", decrypted)
}

func TestRSASignVerify(t *testing.T) {
	// 创建 RSA 实例
	rsaCipher := NewRSA(2048)

	// 生成密钥对
	err := rsaCipher.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	message := "这是需要签名的消息"

	// 使用 SHA256 签名
	signature, err := rsaCipher.SignWithSHA256(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	fmt.Printf("签名结果: %s\n", signature)

	// 使用 SHA256 验证签名
	err = rsaCipher.VerifyWithSHA256(message, signature)
	if err != nil {
		t.Errorf("签名验证失败: %v", err)
	}
	fmt.Println("签名验证成功")

	// 修改消息后验证
	wrongMessage := "这是修改后的消息"
	err = rsaCipher.VerifyWithSHA256(wrongMessage, signature)
	if err == nil {
		t.Error("应该验证失败但验证成功了")
	}
	fmt.Println("修改后的消息验证失败（符合预期）")
}

func TestRSASaveLoadKeys(t *testing.T) {
	// 创建 RSA 实例
	rsaCipher := NewRSA(2048)

	// 生成密钥对
	err := rsaCipher.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	// 保存密钥对到文件
	privateKeyFile := "private.pem"
	publicKeyFile := "public.pem"

	err = rsaCipher.SavePrivateKeyToFile(privateKeyFile)
	if err != nil {
		t.Fatalf("保存私钥失败: %v", err)
	}

	err = rsaCipher.SavePublicKeyToFile(publicKeyFile)
	if err != nil {
		t.Fatalf("保存公钥失败: %v", err)
	}
	defer os.Remove(privateKeyFile)
	defer os.Remove(publicKeyFile)

	// 创建新的 RSA 实例并加载密钥
	newRSACipher := NewRSA(2048)

	err = newRSACipher.LoadPrivateKeyFromFile(privateKeyFile)
	if err != nil {
		t.Fatalf("加载私钥失败: %v", err)
	}

	err = newRSACipher.LoadPublicKeyFromFile(publicKeyFile)
	if err != nil {
		t.Fatalf("加载公钥失败: %v", err)
	}

	// 使用加载的密钥进行加密解密测试
	plaintext := "密钥加载测试"
	ciphertext, err := newRSACipher.EncryptWithOAEP(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	decrypted, err := newRSACipher.DecryptWithOAEP(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}
	fmt.Println("密钥保存和加载测试成功")
}

func TestRSAKeyString(t *testing.T) {
	// 创建 RSA 实例
	rsaCipher := NewRSA(2048)

	// 生成密钥对
	err := rsaCipher.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	// 获取密钥字符串
	privateKeyStr, err := rsaCipher.GetPrivateKeyString()
	if err != nil {
		t.Fatalf("获取私钥字符串失败: %v", err)
	}
	fmt.Printf("私钥:\n%s\n", privateKeyStr)

	publicKeyStr, err := rsaCipher.GetPublicKeyString()
	if err != nil {
		t.Fatalf("获取公钥字符串失败: %v", err)
	}
	fmt.Printf("公钥:\n%s\n", publicKeyStr)

	// 创建新的 RSA 实例并从字符串加载密钥
	newRSACipher := NewRSA(2048)

	err = newRSACipher.LoadPrivateKeyFromString(privateKeyStr)
	if err != nil {
		t.Fatalf("从字符串加载私钥失败: %v", err)
	}

	err = newRSACipher.LoadPublicKeyFromString(publicKeyStr)
	if err != nil {
		t.Fatalf("从字符串加载公钥失败: %v", err)
	}

	// 使用加载的密钥进行加密解密测试
	plaintext := "字符串加载测试"
	ciphertext, err := newRSACipher.EncryptWithOAEP(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	decrypted, err := newRSACipher.DecryptWithOAEP(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}
	fmt.Println("密钥字符串测试成功")
}

func TestPKCS1v15Encryption(t *testing.T) {
	// 创建 RSA 实例
	rsaCipher := NewRSA(2048)

	// 生成密钥对
	err := rsaCipher.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	plaintext := "PKCS1 v1.5 加密测试"

	// 使用 PKCS1 v1.5 填充加密
	ciphertext, err := rsaCipher.EncryptWithPKCS1v15(plaintext)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}

	// 使用 PKCS1 v1.5 填充解密
	decrypted, err := rsaCipher.DecryptWithPKCS1v15(ciphertext)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("解密结果不匹配")
	}
	fmt.Println("PKCS1 v1.5 加密解密测试成功")
}

func TestSHA512SignVerify(t *testing.T) {
	// 创建 RSA 实例
	rsaCipher := NewRSA(2048)

	// 生成密钥对
	err := rsaCipher.GenerateKeyPair()
	if err != nil {
		t.Fatalf("生成密钥对失败: %v", err)
	}

	message := "SHA512 签名测试"

	// 使用 SHA512 签名
	signature, err := rsaCipher.SignWithSHA512(message)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 使用 SHA512 验证签名
	err = rsaCipher.VerifyWithSHA512(message, signature)
	if err != nil {
		t.Errorf("签名验证失败: %v", err)
	}
	fmt.Println("SHA512 签名验证测试成功")
}

// ExampleRSACipher 展示基本用法
func ExampleRSACipher() {
	// 创建 RSA 实例（2048 位）
	rsaCipher := NewRSA(2048)

	// 生成密钥对
	rsaCipher.GenerateKeyPair()

	// 加密消息
	message := "Hello, RSA!"
	encrypted, _ := rsaCipher.EncryptWithOAEP(message)

	// 解密消息
	decrypted, _ := rsaCipher.DecryptWithOAEP(encrypted)

	fmt.Println(decrypted)
	// Output: Hello, RSA!
}
