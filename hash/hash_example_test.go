package hash

import (
	"fmt"
	"testing"
)

func TestHasher_MD5(t *testing.T) {
	hasher := NewHasher(HashMD5)

	data := "Hello, MD5!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("MD5: %s\n", hashHex)
	fmt.Printf("MD5 长度: %d\n", len(hashHex))

	if len(hashHex) != 32 {
		t.Errorf("MD5 哈希长度错误: 期望 32, 得到 %d", len(hashHex))
	}
}

func TestHasher_SHA1(t *testing.T) {
	hasher := NewHasher(HashSHA1)

	data := "Hello, SHA1!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA1: %s\n", hashHex)

	if len(hashHex) != 40 {
		t.Errorf("SHA1 哈希长度错误: 期望 40, 得到 %d", len(hashHex))
	}
}

func TestHasher_SHA256(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	data := "Hello, SHA256!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA256: %s\n", hashHex)

	if len(hashHex) != 64 {
		t.Errorf("SHA256 哈希长度错误: 期望 64, 得到 %d", len(hashHex))
	}
}

func TestHasher_SHA384(t *testing.T) {
	hasher := NewHasher(HashSHA384)

	data := "Hello, SHA384!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA384: %s\n", hashHex)

	if len(hashHex) != 96 {
		t.Errorf("SHA384 哈希长度错误: 期望 96, 得到 %d", len(hashHex))
	}
}

func TestHasher_SHA512(t *testing.T) {
	hasher := NewHasher(HashSHA512)

	data := "Hello, SHA512!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA512: %s\n", hashHex)

	if len(hashHex) != 128 {
		t.Errorf("SHA512 哈希长度错误: 期望 128, 得到 %d", len(hashHex))
	}
}

func TestHasher_SHA224(t *testing.T) {
	hasher := NewHasher(HashSHA224)

	data := "Hello, SHA224!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA224: %s\n", hashHex)

	if len(hashHex) != 56 {
		t.Errorf("SHA224 哈希长度错误: 期望 56, 得到 %d", len(hashHex))
	}
}

func TestHasher_SHA512_224(t *testing.T) {
	hasher := NewHasher(HashSHA512_224)

	data := "Hello, SHA512/224!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA512/224: %s\n", hashHex)
}

func TestHasher_SHA512_256(t *testing.T) {
	hasher := NewHasher(HashSHA512_256)

	data := "Hello, SHA512/256!"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA512/256: %s\n", hashHex)
}

func TestHasher_Base64(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	data := "Hello, Base64!"

	hashBase64, err := hasher.HashStringBase64(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA256 (Base64): %s\n", hashBase64)
}

func TestHasher_Bytes(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	data := "Hello, Bytes!"

	hashBytes, err := hasher.HashString(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("SHA256 字节长度: %d\n", len(hashBytes))

	if len(hashBytes) != 32 {
		t.Errorf("SHA256 字节长度错误: 期望 32, 得到 %d", len(hashBytes))
	}
}

func TestHasher_GetHashSize(t *testing.T) {
	tests := []struct {
		hashType HashType
		size     int
	}{
		{HashMD5, 16},
		{HashSHA1, 20},
		{HashSHA224, 28},
		{HashSHA256, 32},
		{HashSHA384, 48},
		{HashSHA512, 64},
		{HashSHA512_224, 28},
		{HashSHA512_256, 32},
	}

	for _, test := range tests {
		hasher := NewHasher(test.hashType)
		size := hasher.GetHashSize()

		if size != test.size {
			t.Errorf("%s 哈希大小错误: 期望 %d, 得到 %d", test.hashType, test.size, size)
		}

		fmt.Printf("%s 哈希大小: %d 字节\n", test.hashType, size)
	}
}

func TestHasher_SetHashType(t *testing.T) {
	hasher := NewHasher(HashMD5)

	hasher.SetHashType(HashSHA256)

	if hasher.GetHashType() != HashSHA256 {
		t.Error("设置哈希类型失败")
	}

	fmt.Println("设置哈希类型测试成功")
}

func TestHasher_Incremental(t *testing.T) {
	hasher := NewHasher(HashSHA256)
	incremental := hasher.NewHashIncremental()

	// 分批写入数据
	incremental.Write([]byte("Hello, "))
	incremental.Write([]byte("Incremental "))
	incremental.Write([]byte("Hash!"))

	hashHex := incremental.SumHex()

	fmt.Printf("增量哈希: %s\n", hashHex)

	// 验证与一次性哈希结果一致
	expectedHash, _ := hasher.HashStringHex("Hello, Incremental Hash!")

	if hashHex != expectedHash {
		t.Error("增量哈希与一次性哈希结果不一致")
	}

	// 测试重置
	incremental.Reset()
	incremental.Write([]byte("Test"))

	hashAfterReset := incremental.SumHex()
	expectedAfterReset, _ := hasher.HashStringHex("Test")

	if hashAfterReset != expectedAfterReset {
		t.Error("重置后哈希计算错误")
	}

	fmt.Println("增量哈希测试成功")
}

func TestMD5(t *testing.T) {
	data := "Hello, MD5!"

	hash := MD5(data)

	fmt.Printf("MD5: %s\n", hash)
	fmt.Printf("MD5 长度: %d\n", len(hash))
}

func TestSHA1(t *testing.T) {
	data := "Hello, SHA1!"

	hash := SHA1(data)

	fmt.Printf("SHA1: %s\n", hash)
}

func TestSHA256(t *testing.T) {
	data := "Hello, SHA256!"

	hash := SHA256(data)

	fmt.Printf("SHA256: %s\n", hash)
}

func TestSHA384(t *testing.T) {
	data := "Hello, SHA384!"

	hash := SHA384(data)

	fmt.Printf("SHA384: %s\n", hash)
}

func TestSHA512(t *testing.T) {
	data := "Hello, SHA512!"

	hash := SHA512(data)

	fmt.Printf("SHA512: %s\n", hash)
}

func TestMD5Base64(t *testing.T) {
	data := "Hello, MD5 Base64!"

	hash := MD5Base64(data)

	fmt.Printf("MD5 (Base64): %s\n", hash)
}

func TestSHA256Base64(t *testing.T) {
	data := "Hello, SHA256 Base64!"

	hash := SHA256Base64(data)

	fmt.Printf("SHA256 (Base64): %s\n", hash)
}

func TestHashAll(t *testing.T) {
	data := "Hello, All Hashes!"

	hashes := HashAll(data)

	for hashType, hash := range hashes {
		fmt.Printf("%s: %s\n", hashType, hash)
	}

	if len(hashes) != 8 {
		t.Errorf("哈希数量错误: 期望 8, 得到 %d", len(hashes))
	}
}

func TestHashAllBase64(t *testing.T) {
	data := "Hello, All Hashes Base64!"

	hashes := HashAllBase64(data)

	for hashType, hash := range hashes {
		fmt.Printf("%s (Base64): %s\n", hashType, hash)
	}

	if len(hashes) != 8 {
		t.Errorf("哈希数量错误: 期望 8, 得到 %d", len(hashes))
	}
}

func TestHasher_UTF8(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	data := "中文测试 🎉 中文和 Emoji"

	hashHex, err := hasher.HashStringHex(data)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("UTF-8 哈希: %s\n", hashHex)
}

func TestHasher_LargeData(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	// 生成大文本
	var largeText string
	for i := 0; i < 10000; i++ {
		largeText += "这是一段较长的测试数据。"
	}

	hashHex, err := hasher.HashStringHex(largeText)
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	fmt.Printf("大数据哈希长度: %d\n", len(hashHex))

	if len(hashHex) != 64 {
		t.Errorf("SHA256 哈希长度错误")
	}
}

func TestHasher_DifferentData(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	data1 := "数据1"
	data2 := "数据2"

	hash1, _ := hasher.HashStringHex(data1)
	hash2, _ := hasher.HashStringHex(data2)

	if hash1 == hash2 {
		t.Error("不同数据应该产生不同的哈希值")
	}

	fmt.Println("不同数据测试成功")
}

func TestHasher_SameData(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	data := "相同数据"

	hash1, _ := hasher.HashStringHex(data)
	hash2, _ := hasher.HashStringHex(data)

	if hash1 != hash2 {
		t.Error("相同数据应该产生相同的哈希值")
	}

	fmt.Println("相同数据测试成功")
}

func TestHasher_EmptyData(t *testing.T) {
	hasher := NewHasher(HashSHA256)

	hash, err := hasher.HashStringHex("")
	if err != nil {
		t.Fatalf("计算空字符串哈希失败: %v", err)
	}

	// SHA256 空字符串的固定哈希值
	emptyHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	if hash != emptyHash {
		t.Errorf("空字符串哈希值错误")
	}

	fmt.Printf("空字符串哈希: %s\n", hash)
}

func TestHasher_DefaultHashType(t *testing.T) {
	hasher := NewHasher("Unknown")

	hashHex, err := hasher.HashStringHex("Test")
	if err != nil {
		t.Fatalf("计算哈希失败: %v", err)
	}

	// 默认应该是 SHA256
	if len(hashHex) != 64 {
		t.Errorf("默认哈希类型应该产生 64 字符的十六进制字符串")
	}

	fmt.Println("默认哈希类型测试成功")
}

func TestHasher_SwitchHashType(t *testing.T) {
	hasher := NewHasher(HashMD5)

	data := "Test"

	// 计算 MD5
	hasher.SetHashType(HashMD5)
	md5Hash, _ := hasher.HashStringHex(data)

	// 切换到 SHA256
	hasher.SetHashType(HashSHA256)
	sha256Hash, _ := hasher.HashStringHex(data)

	if len(md5Hash) != 32 {
		t.Errorf("MD5 哈希长度错误")
	}

	if len(sha256Hash) != 64 {
		t.Errorf("SHA256 哈希长度错误")
	}

	fmt.Println("切换哈希类型测试成功")
}

// ExampleHasher 展示基本用法
func ExampleHasher() {
	hasher := NewHasher(HashSHA256)

	hash, _ := hasher.HashStringHex("Hello, World!")

	fmt.Println(len(hash))
	// Output: 64
}

// ExampleHasher_incremental 展示增量哈希
func ExampleHasher_incremental() {
	hasher := NewHasher(HashSHA256)
	incremental := hasher.NewHashIncremental()

	incremental.Write([]byte("Hello, "))
	incremental.Write([]byte("World!"))

	hash := incremental.SumHex()

	fmt.Println(len(hash))
	// Output: 64
}

// ExampleSHA256 展示 SHA256 简化用法
func ExampleSHA256() {
	hash := SHA256("Hello, World!")

	fmt.Println(len(hash))
	// Output: 64
}
