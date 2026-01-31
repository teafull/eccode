package aes

import (
	"fmt"
	"testing"
)

func TestPaddingModes(t *testing.T) {
	testData := []byte("Hello, Padding!")
	blockSize := 16

	paddingModes := []PaddingMode{
		PaddingZeroPadding,
		PaddingPKCS5Padding,
		PaddingPKCS7Padding,
		PaddingX923Padding,
		PaddingISO10126Padding,
		PaddingISO97971Padding,
		PaddingISO7816_4Padding,
		PaddingPBOC2Padding,
		PaddingTBCPadding,
	}

	padding := NewPadding()

	for _, mode := range paddingModes {
		t.Run(mode.String(), func(t *testing.T) {
			padded, err := padding.Pad(testData, blockSize, mode)
			if err != nil {
				t.Fatalf("补码失败 [%s]: %v", mode, err)
			}

			if len(padded)%blockSize != 0 {
				t.Errorf("补码后长度 %d 不是块大小 %d 的倍数", len(padded), blockSize)
			}

			unpadded, err := padding.Unpad(padded, mode)
			if err != nil {
				t.Fatalf("去补码失败 [%s]: %v", mode, err)
			}

			if string(unpadded) != string(testData) {
				t.Errorf("去补码后数据不匹配\n期望: %s\n得到: %s", string(testData), string(unpadded))
			}

			fmt.Printf("✓ %s: 原始长度=%d, 填充后长度=%d\n", mode, len(testData), len(padded))
		})
	}
}

func TestPadding_ZeroPadding(t *testing.T) {
	padding := NewPadding()
	data := []byte("ABC")

	padded, _ := padding.Pad(data, 8, PaddingZeroPadding)
	expected := []byte{'A', 'B', 'C', 0, 0, 0, 0, 0}
	for i := range padded {
		if padded[i] != expected[i] {
			t.Errorf("ZeroPadding 不匹配: 期望 %v, 得到 %v", expected, padded)
		}
	}
}

func TestPadding_PKCS7Padding(t *testing.T) {
	padding := NewPadding()

	testCases := []struct {
		data     string
		expected int
	}{
		{"Hello", 16},
		{"Hello World!", 16},
		{"A", 16},
	}

	for _, tc := range testCases {
		padded, err := padding.Pad([]byte(tc.data), 16, PaddingPKCS7Padding)
		if err != nil {
			t.Errorf("PKCS7 补码失败: %v", err)
			continue
		}

		if len(padded) != tc.expected {
			t.Errorf("PKCS7 补码长度错误 (%s): 期望 %d, 得到 %d", tc.data, tc.expected, len(padded))
		}

		unpadded, err := padding.Unpad(padded, PaddingPKCS7Padding)
		if err != nil {
			t.Errorf("PKCS7 去补码失败: %v", err)
			continue
		}

		if string(unpadded) != tc.data {
			t.Errorf("PKCS7 去补码后数据不匹配: 期望 %s, 得到 %s", tc.data, string(unpadded))
		}
	}
}

func TestPadding_PKCS7Padding_FullBlock(t *testing.T) {
	padding := NewPadding()
	data := []byte("Exactly16Bytes!!") // 正好 16 字节

	// PKCS7 对于正好是块大小倍数的数据，会添加一个完整的块
	padded, err := padding.Pad(data, 16, PaddingPKCS7Padding)
	if err != nil {
		t.Fatalf("PKCS7 补码失败: %v", err)
	}

	// 应该添加一个完整的16字节块，总共32字节
	if len(padded) != 32 {
		t.Errorf("PKCS7 补码长度错误: 期望 32, 得到 %d", len(padded))
	}

	unpadded, err := padding.Unpad(padded, PaddingPKCS7Padding)
	if err != nil {
		t.Fatalf("PKCS7 去补码失败: %v", err)
	}

	if string(unpadded) != string(data) {
		t.Errorf("PKCS7 去补码后数据不匹配")
	}
}

func TestPadding_X923Padding(t *testing.T) {
	padding := NewPadding()
	data := []byte("Hello")

	padded, _ := padding.Pad(data, 8, PaddingX923Padding)
	// 最后一个字节应该是填充长度（3）
	if padded[len(padded)-1] != 3 {
		t.Errorf("X923 最后字节应该是 3, 得到 %d", padded[len(padded)-1])
	}

	// 前面应该是 0x00
	for i := 5; i < 7; i++ {
		if padded[i] != 0 {
			t.Errorf("X923 填充字节应该是 0, 得到 %d", padded[i])
		}
	}
}

func TestPadding_ISO97971Padding(t *testing.T) {
	padding := NewPadding()
	data := []byte("Hello")

	padded, _ := padding.Pad(data, 8, PaddingISO97971Padding)
	// 第一个填充字节应该是 0x80
	if padded[5] != 0x80 {
		t.Errorf("ISO97971 第一个填充字节应该是 0x80, 得到 %02x", padded[5])
	}

	// 后面应该是 0x00
	for i := 6; i < 8; i++ {
		if padded[i] != 0 {
			t.Errorf("ISO97971 填充字节应该是 0, 得到 %d", padded[i])
		}
	}
}

func TestAESWithCustomPadding(t *testing.T) {
	key := []byte("1234567890123456") // 16 字节
	aesCipher, err := NewAESWithKey(key)
	if err != nil {
		t.Fatalf("创建 AES 失败: %v", err)
	}

	plaintext := "Hello, Custom Padding!"
	paddingModes := []PaddingMode{
		PaddingZeroPadding,
		PaddingPKCS5Padding,
		PaddingPKCS7Padding,
		PaddingX923Padding,
		PaddingISO97971Padding,
		PaddingPBOC2Padding,
	}

	for _, mode := range paddingModes {
		t.Run(fmt.Sprintf("CBC_%s", mode), func(t *testing.T) {
			encrypted, err := aesCipher.EncryptWithCBCAndPadding(plaintext, mode)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}

			decrypted, err := aesCipher.DecryptWithCBCAndPadding(encrypted, mode)
			if err != nil {
				t.Fatalf("解密失败: %v", err)
			}

			if decrypted != plaintext {
				t.Errorf("解密结果不匹配\n期望: %s\n得到: %s", plaintext, decrypted)
			}

			fmt.Printf("✓ CBC + %s: 加解密成功\n", mode)
		})

		t.Run(fmt.Sprintf("ECB_%s", mode), func(t *testing.T) {
			encrypted, err := aesCipher.EncryptWithECBAndPadding(plaintext, mode)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}

			decrypted, err := aesCipher.DecryptWithECBAndPadding(encrypted, mode)
			if err != nil {
				t.Fatalf("解密失败: %v", err)
			}

			if decrypted != plaintext {
				t.Errorf("解密结果不匹配\n期望: %s\n得到: %s", plaintext, decrypted)
			}

			fmt.Printf("✓ ECB + %s: 加解密成功\n", mode)
		})
	}
}

func TestPadding_TBCPadding(t *testing.T) {
	padding := NewPadding()
	data := []byte("Hello")

	padded, _ := padding.Pad(data, 8, PaddingTBCPadding)
	fmt.Printf("TBC 填充结果: %02x\n", padded)

	unpadded, err := padding.Unpad(padded, PaddingTBCPadding)
	if err != nil {
		t.Errorf("TBC 去补码失败: %v", err)
	}

	if string(unpadded) != string(data) {
		t.Errorf("TBC 去补码后数据不匹配: 期望 %q (%02x), 得到 %q (%02x)", string(data), data, string(unpadded), unpadded)
	}
}

func TestPadding_ISO10126Padding(t *testing.T) {
	padding := NewPadding()
	data := []byte("Hello")

	padded, _ := padding.Pad(data, 8, PaddingISO10126Padding)
	// 最后一个字节应该是填充长度（3）
	if padded[len(padded)-1] != 3 {
		t.Errorf("ISO10126 最后字节应该是 3, 得到 %d", padded[len(padded)-1])
	}

	// 前面的填充字节应该是随机的（不能全部是 0x00）
	hasNonZero := false
	for i := 5; i < 7; i++ {
		if padded[i] != 0 {
			hasNonZero = true
			break
		}
	}
	if !hasNonZero {
		t.Logf("ISO10126 警告: 随机填充全为 0（罕见但可能）")
	}

	unpadded, err := padding.Unpad(padded, PaddingISO10126Padding)
	if err != nil {
		t.Errorf("ISO10126 去补码失败: %v", err)
	}

	if string(unpadded) != string(data) {
		t.Errorf("ISO10126 去补码后数据不匹配")
	}
}

func TestPadding_EmptyData(t *testing.T) {
	padding := NewPadding()
	data := []byte("")

	modes := []PaddingMode{
		PaddingZeroPadding,
		PaddingPKCS7Padding,
		PaddingX923Padding,
		PaddingISO97971Padding,
	}

	for _, mode := range modes {
		padded, err := padding.Pad(data, 16, mode)
		if err != nil {
			t.Errorf("[%s] 填充空数据失败: %v", mode, err)
			continue
		}

		unpadded, err := padding.Unpad(padded, mode)
		if err != nil {
			t.Errorf("[%s] 去填充空数据失败: %v", mode, err)
			continue
		}

		if len(unpadded) != 0 {
			t.Errorf("[%s] 空数据去填充后应该是空, 得到 %d 字节", mode, len(unpadded))
		}
	}
}

func TestPadding_ExactBlockSize(t *testing.T) {
	padding := NewPadding()
	data := []byte("Exactly16Bytes!!") // 正好 16 字节

	// 对于 NoPadding，应该不做任何填充
	padded, err := padding.Pad(data, 16, PaddingNoPadding)
	if err != nil {
		t.Errorf("NoPadding 填充失败: %v", err)
	}
	if len(padded) != len(data) {
		t.Errorf("NoPadding: 长度应该不变")
	}

	unpadded, err := padding.Unpad(padded, PaddingNoPadding)
	if err != nil {
		t.Errorf("NoPadding 去填充失败: %v", err)
	}
	if string(unpadded) != string(data) {
		t.Errorf("NoPadding 去填充后数据不匹配")
	}

	// 对于其他模式，应该添加一个完整的块
	modes := []PaddingMode{
		PaddingPKCS7Padding,
		PaddingZeroPadding,
		PaddingX923Padding,
	}

	for _, mode := range modes {
		padded, err := padding.Pad(data, 16, mode)
		if err != nil {
			t.Errorf("[%s] 填充失败: %v", mode, err)
			continue
		}
		if len(padded) != 32 {
			t.Errorf("[%s] 应该添加一个完整块, 得到 %d 字节", mode, len(padded))
		}

		unpadded, err := padding.Unpad(padded, mode)
		if err != nil {
			t.Errorf("[%s] 去填充失败: %v", mode, err)
			continue
		}
		if string(unpadded) != string(data) {
			t.Errorf("[%s] 去填充后数据不匹配", mode)
		}
	}
}

func TestPaddingMode_String(t *testing.T) {
	modes := map[PaddingMode]string{
		PaddingNoPadding:        "NoPadding",
		PaddingZeroPadding:      "ZeroPadding",
		PaddingPKCS5Padding:     "PKCS5Padding",
		PaddingPKCS7Padding:     "PKCS7Padding",
		PaddingX923Padding:      "X923Padding",
		PaddingISO10126Padding:  "ISO10126Padding",
		PaddingISO97971Padding:  "ISO97971Padding",
		PaddingISO7816_4Padding: "ISO7816_4Padding",
		PaddingPBOC2Padding:     "PBOC2Padding",
		PaddingTBCPadding:       "TBCPadding",
		PaddingPKCS1Padding:     "PKCS1Padding",
	}

	for mode, expected := range modes {
		if mode.String() != expected {
			t.Errorf("PaddingMode.String(): 期望 %s, 得到 %s", expected, mode.String())
		}
	}
}

// ExamplePadding 展示补码的基本用法
func ExamplePadding() {
	padding := NewPadding()
	data := []byte("Hello")

	// PKCS7 填充
	padded, _ := padding.Pad(data, 8, PaddingPKCS7Padding)
	unpadded, _ := padding.Unpad(padded, PaddingPKCS7Padding)

	fmt.Println(string(unpadded))
	// Output: Hello
}

func TestPadding_PKCS1Padding(t *testing.T) {
	padding := NewPadding()
	data := []byte("Hello")

	// PKCS1 需要至少 11 字节填充，所以块大小至少要是 16
	padded, err := padding.Pad(data, 16, PaddingPKCS1Padding)
	if err != nil {
		t.Fatalf("PKCS1 填充失败: %v", err)
	}

	// 验证格式: 0x00 || 0x02
	if padded[0] != 0x00 {
		t.Errorf("PKCS1 第一个字节应该是 0x00, 得到 %02x", padded[0])
	}
	if padded[1] != 0x02 {
		t.Errorf("PKCS1 第二个字节应该是 0x02, 得到 %02x", padded[1])
	}

	unpadded, err := padding.Unpad(padded, PaddingPKCS1Padding)
	if err != nil {
		t.Fatalf("PKCS1 去填充失败: %v", err)
	}

	if string(unpadded) != string(data) {
		t.Errorf("PKCS1 去填充后数据不匹配: 期望 %s, 得到 %s", string(data), string(unpadded))
	}

	fmt.Printf("✓ PKCS1Padding: 原始长度=%d, 填充后长度=%d\n", len(data), len(padded))
}

// ExampleAESCipher_EncryptWithCBCAndPadding 展示自定义补码的 AES 加密
func ExampleAESCipher_EncryptWithCBCAndPadding() {
	key := []byte("1234567890123456")
	aesCipher, _ := NewAESWithKey(key)

	// 使用 ISO97971 填充模式加密
	encrypted, _ := aesCipher.EncryptWithCBCAndPadding("Hello", PaddingISO97971Padding)
	decrypted, _ := aesCipher.DecryptWithCBCAndPadding(encrypted, PaddingISO97971Padding)

	fmt.Println(len(decrypted) > 0)
	// Output: true
}

// ExamplePadding_pkcs1Pad 展示 PKCS1 填充
func ExamplePadding_pkcs1Pad() {
	padding := NewPadding()
	data := []byte("Hello")

	// PKCS1 填充
	padded, _ := padding.Pad(data, 16, PaddingPKCS1Padding)
	unpadded, _ := padding.Unpad(padded, PaddingPKCS1Padding)

	fmt.Println(string(unpadded))
	// Output: Hello
}

func TestPadding_PKCS1Padding_Basic(t *testing.T) {
	padding := NewPadding()
	data := []byte("Hello")

	// PKCS1 需要至少 11 字节填充，所以块大小至少要是 16
	padded, err := padding.Pad(data, 16, PaddingPKCS1Padding)
	if err != nil {
		t.Fatalf("PKCS1 填充失败: %v", err)
	}

	// 验证格式: 0x00 || 0x02
	if padded[0] != 0x00 {
		t.Errorf("PKCS1 第一个字节应该是 0x00, 得到 %02x", padded[0])
	}
	if padded[1] != 0x02 {
		t.Errorf("PKCS1 第二个字节应该是 0x02, 得到 %02x", padded[1])
	}

	unpadded, err := padding.Unpad(padded, PaddingPKCS1Padding)
	if err != nil {
		t.Fatalf("PKCS1 去填充失败: %v", err)
	}

	if string(unpadded) != string(data) {
		t.Errorf("PKCS1 去填充后数据不匹配: 期望 %s, 得到 %s", string(data), string(unpadded))
	}

	fmt.Printf("✓ PKCS1Padding: 原始长度=%d, 填充后长度=%d\n", len(data), len(padded))
}
