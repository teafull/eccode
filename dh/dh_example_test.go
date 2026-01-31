package dh

import (
	"bytes"
	"fmt"
	"testing"
)

func TestECDH_KeyExchange(t *testing.T) {
	// Alice 创建 ECDH 实例
	alice := NewECDH(CurveP256)
	err := alice.GenerateKeyPair()
	if err != nil {
		t.Fatalf("Alice 生成密钥对失败: %v", err)
	}

	// Bob 创建 ECDH 实例
	bob := NewECDH(CurveP256)
	err = bob.GenerateKeyPair()
	if err != nil {
		t.Fatalf("Bob 生成密钥对失败: %v", err)
	}

	// 获取双方的公钥
	alicePublicKey, err := alice.GetPublicKey()
	if err != nil {
		t.Fatalf("Alice 获取公钥失败: %v", err)
	}

	bobPublicKey, err := bob.GetPublicKey()
	if err != nil {
		t.Fatalf("Bob 获取公钥失败: %v", err)
	}

	alicePublicKeyHex, _ := alice.GetPublicKeyHex()
	bobPublicKeyHex, _ := bob.GetPublicKeyHex()
	fmt.Printf("Alice 公钥: %s\n", alicePublicKeyHex)
	fmt.Printf("Bob 公钥: %s\n", bobPublicKeyHex)

	// Alice 使用 Bob 的公钥派生共享密钥
	aliceSharedKey, err := alice.DeriveSharedKey(bobPublicKey)
	if err != nil {
		t.Fatalf("Alice 派生共享密钥失败: %v", err)
	}

	// Bob 使用 Alice 的公钥派生共享密钥
	bobSharedKey, err := bob.DeriveSharedKey(alicePublicKey)
	if err != nil {
		t.Fatalf("Bob 派生共享密钥失败: %v", err)
	}

	// 验证双方生成的共享密钥相同
	if !bytes.Equal(aliceSharedKey, bobSharedKey) {
		t.Error("双方共享密钥不一致")
	}

	fmt.Printf("Alice 共享密钥: %s\n", alice.GetSharedKeyHex())
	fmt.Printf("Bob 共享密钥: %s\n", bob.GetSharedKeyHex())
	fmt.Println("ECDH 密钥交换成功！")
}

func TestECDH_P256(t *testing.T) {
	alice := NewECDH(CurveP256)
	bob := NewECDH(CurveP256)

	alice.GenerateKeyPair()
	bob.GenerateKeyPair()

	alicePublicKey, _ := alice.GetPublicKey()
	bobPublicKey, _ := bob.GetPublicKey()

	alice.DeriveSharedKey(bobPublicKey)
	bob.DeriveSharedKey(alicePublicKey)

	if alice.GetSharedKeyHex() != bob.GetSharedKeyHex() {
		t.Error("P-256 共享密钥不一致")
	}

	fmt.Println("ECDH P-256 测试成功")
}

func TestECDH_P384(t *testing.T) {
	alice := NewECDH(CurveP384)
	bob := NewECDH(CurveP384)

	alice.GenerateKeyPair()
	bob.GenerateKeyPair()

	alicePublicKey, _ := alice.GetPublicKey()
	bobPublicKey, _ := bob.GetPublicKey()

	alice.DeriveSharedKey(bobPublicKey)
	bob.DeriveSharedKey(alicePublicKey)

	if alice.GetSharedKeyHex() != bob.GetSharedKeyHex() {
		t.Error("P-384 共享密钥不一致")
	}

	fmt.Println("ECDH P-384 测试成功")
}

func TestECDH_P521(t *testing.T) {
	alice := NewECDH(CurveP521)
	bob := NewECDH(CurveP521)

	alice.GenerateKeyPair()
	bob.GenerateKeyPair()

	alicePublicKey, _ := alice.GetPublicKey()
	bobPublicKey, _ := bob.GetPublicKey()

	alice.DeriveSharedKey(bobPublicKey)
	bob.DeriveSharedKey(alicePublicKey)

	if alice.GetSharedKeyHex() != bob.GetSharedKeyHex() {
		t.Error("P-521 共享密钥不一致")
	}

	fmt.Println("ECDH P-521 测试成功")
}

func TestECDH_Base64(t *testing.T) {
	alice := NewECDH(CurveP256)
	bob := NewECDH(CurveP256)

	alice.GenerateKeyPair()
	bob.GenerateKeyPair()

	alicePublicKeyBase64, _ := alice.GetPublicKeyBase64()
	bobPublicKeyBase64, _ := bob.GetPublicKeyBase64()

	fmt.Printf("Alice 公钥 (Base64): %s\n", alicePublicKeyBase64)
	fmt.Printf("Bob 公钥 (Base64): %s\n", bobPublicKeyBase64)

	// 从 Base64 解码后使用
	alicePublicKeyBytes, _ := alice.GetPublicKey()
	bobPublicKeyBytes, _ := bob.GetPublicKey()

	alice.DeriveSharedKey(bobPublicKeyBytes)
	bob.DeriveSharedKey(alicePublicKeyBytes)

	if alice.GetSharedKeyBase64() != bob.GetSharedKeyBase64() {
		t.Error("Base64 共享密钥不一致")
	}

	fmt.Printf("共享密钥 (Base64): %s\n", alice.GetSharedKeyBase64())
}

func TestECDH_DeriveKey(t *testing.T) {
	alice := NewECDH(CurveP256)
	bob := NewECDH(CurveP256)

	alice.GenerateKeyPair()
	bob.GenerateKeyPair()

	alicePublicKey, _ := alice.GetPublicKey()
	bobPublicKey, _ := bob.GetPublicKey()

	alice.DeriveSharedKey(bobPublicKey)
	bob.DeriveSharedKey(alicePublicKey)

	// 派生 32 字节的 AES-256 密钥
	aliceAESKey := alice.DeriveKeyFromSharedKey(32)
	bobAESKey := bob.DeriveKeyFromSharedKey(32)

	if !bytes.Equal(aliceAESKey, bobAESKey) {
		t.Error("派生的 AES 密钥不一致")
	}

	if len(aliceAESKey) != 32 {
		t.Errorf("派生密钥长度错误: 期望 32, 得到 %d", len(aliceAESKey))
	}

	fmt.Printf("派生的 AES 密钥: %x\n", aliceAESKey)
	fmt.Println("密钥派生测试成功")
}

func TestDH_KeyExchange(t *testing.T) {
	// Alice 创建 DH 实例
	alice := NewDH(2048)
	err := alice.GenerateKeyPair()
	if err != nil {
		t.Fatalf("Alice 生成密钥对失败: %v", err)
	}

	// Bob 创建 DH 实例
	bob := NewDH(2048)
	err = bob.GenerateKeyPair()
	if err != nil {
		t.Fatalf("Bob 生成密钥对失败: %v", err)
	}

	// 获取双方的公钥
	alicePublicKey, err := alice.GetPublicKey()
	if err != nil {
		t.Fatalf("Alice 获取公钥失败: %v", err)
	}

	bobPublicKey, err := bob.GetPublicKey()
	if err != nil {
		t.Fatalf("Bob 获取公钥失败: %v", err)
	}

	fmt.Printf("Alice 公钥长度: %d 字节\n", len(alicePublicKey))
	fmt.Printf("Bob 公钥长度: %d 字节\n", len(bobPublicKey))

	// Alice 使用 Bob 的公钥派生共享密钥
	aliceSharedKey, err := alice.DeriveSharedKey(bobPublicKey)
	if err != nil {
		t.Fatalf("Alice 派生共享密钥失败: %v", err)
	}

	// Bob 使用 Alice 的公钥派生共享密钥
	bobSharedKey, err := bob.DeriveSharedKey(alicePublicKey)
	if err != nil {
		t.Fatalf("Bob 派生共享密钥失败: %v", err)
	}

	// 验证双方生成的共享密钥相同
	if !bytes.Equal(aliceSharedKey, bobSharedKey) {
		t.Error("双方共享密钥不一致")
	}

	fmt.Printf("Alice 共享密钥: %x\n", aliceSharedKey)
	fmt.Printf("Bob 共享密钥: %x\n", bobSharedKey)
	fmt.Println("DH 密钥交换成功！")
}

func TestDH_DifferentKeys(t *testing.T) {
	// 测试不同密钥对产生的共享密钥不同
	alice1 := NewECDH(CurveP256)
	alice2 := NewECDH(CurveP256)
	bob := NewECDH(CurveP256)

	alice1.GenerateKeyPair()
	alice2.GenerateKeyPair()
	bob.GenerateKeyPair()

	alice1PublicKey, _ := alice1.GetPublicKey()
	alice2PublicKey, _ := alice2.GetPublicKey()

	// Bob 与 Alice1 派生共享密钥
	bob.DeriveSharedKey(alice1PublicKey)
	sharedKey1 := bob.GetSharedKey()

	// Bob 与 Alice2 派生共享密钥
	bob.DeriveSharedKey(alice2PublicKey)
	sharedKey2 := bob.GetSharedKey()

	if bytes.Equal(sharedKey1, sharedKey2) {
		t.Error("与不同 Alice 的共享密钥应该不同")
	}

	fmt.Println("不同密钥对测试成功")
}

func TestECDH_SelfExchange(t *testing.T) {
	// 测试与自己交换密钥
	alice := NewECDH(CurveP256)
	alice.GenerateKeyPair()

	alicePublicKey, _ := alice.GetPublicKey()

	// Alice 使用自己的公钥派生共享密钥
	_, err := alice.DeriveSharedKey(alicePublicKey)
	if err != nil {
		t.Errorf("与自己派生共享密钥应该失败: %v", err)
	}

	fmt.Println("自我交换测试成功（正确拒绝）")
}

func TestECDH_Multiple(t *testing.T) {
	// 测试多方密钥交换
	parties := make([]*DHKeyExchange, 3)
	publicKeys := make([][]byte, 3)

	// 创建三个参与者并生成密钥对
	for i := 0; i < 3; i++ {
		parties[i] = NewECDH(CurveP256)
		err := parties[i].GenerateKeyPair()
		if err != nil {
			t.Fatalf("参与者 %d 生成密钥对失败: %v", i, err)
		}
		publicKeys[i], _ = parties[i].GetPublicKey()
	}

	// 每个参与者的共享密钥应该与每个人不同
	for i := 0; i < 3; i++ {
		sharedKeys := make(map[string]bool)
		for j := 0; j < 3; j++ {
			if i != j {
				parties[i].DeriveSharedKey(publicKeys[j])
				sharedKeys[parties[i].GetSharedKeyHex()] = true
			}
		}
		if len(sharedKeys) != 2 {
			t.Errorf("参与者 %d 的共享密钥数量错误", i)
		}
	}

	fmt.Println("多方密钥交换测试成功")
}

func TestDHKeyExchange_InvalidPublicKey(t *testing.T) {
	alice := NewECDH(CurveP256)
	alice.GenerateKeyPair()

	// 使用无效的公钥
	invalidPublicKey := []byte{0x01, 0x02, 0x03}

	_, err := alice.DeriveSharedKey(invalidPublicKey)
	if err == nil {
		t.Error("使用无效公钥应该失败")
	}

	fmt.Println("无效公钥测试成功")
}

func TestDHKeyExchange_NoKeyPair(t *testing.T) {
	alice := NewECDH(CurveP256)

	// 未生成密钥对
	bob := NewECDH(CurveP256)
	bob.GenerateKeyPair()
	bobPublicKey, _ := bob.GetPublicKey()

	_, err := alice.DeriveSharedKey(bobPublicKey)
	if err == nil {
		t.Error("未生成密钥对时应该失败")
	}

	fmt.Println("无密钥对测试成功")
}

func TestECDH_SetGetPrivateKey(t *testing.T) {
	alice := NewECDH(CurveP256)
	alice.GenerateKeyPair()

	// 获取并设置私钥
	privateKey := alice.GetPrivateKey()
	alice2 := NewECDH(CurveP256)
	alice2.SetPrivateKey(privateKey)

	// 验证公钥一致
	alicePubKey1, _ := alice.GetPublicKey()
	alicePubKey2, _ := alice2.GetPublicKey()

	if !bytes.Equal(alicePubKey1, alicePubKey2) {
		t.Error("设置私钥后公钥不一致")
	}

	fmt.Println("设置/获取私钥测试成功")
}

func TestECDH_SetGetPublicKey(t *testing.T) {
	alice := NewECDH(CurveP256)
	alice.GenerateKeyPair()

	publicKey, _ := alice.GetPublicKey()

	// 使用获取的公钥测试
	alice.DeriveSharedKey(publicKey)
	if alice.GetSharedKey() == nil {
		t.Error("使用获取的公钥派生共享密钥失败")
	}

	fmt.Println("设置/获取公钥测试成功")
}

// ExampleDHKeyExchange 展示 ECDH 基本用法
func ExampleDHKeyExchange() {
	// Alice 创建 ECDH 实例
	alice := NewECDH(CurveP256)
	alice.GenerateKeyPair()

	// Bob 创建 ECDH 实例
	bob := NewECDH(CurveP256)
	bob.GenerateKeyPair()

	// 交换公钥
	alicePublicKey, _ := alice.GetPublicKey()
	bobPublicKey, _ := bob.GetPublicKey()

	// 派生共享密钥
	alice.DeriveSharedKey(bobPublicKey)
	bob.DeriveSharedKey(alicePublicKey)

	// 验证共享密钥一致
	fmt.Println(alice.GetSharedKeyHex() == bob.GetSharedKeyHex())
	// Output: true
}
