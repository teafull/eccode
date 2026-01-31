# eccode - 加密工具库

一个功能完整的 Go 语言加密工具库，包含对称加密、非对称加密、哈希算法、HMAC 和国密算法支持。

## 目录

- [特性](#特性)
- [安装](#安装)
- [AES 对称加密](#aes-对称加密)
- [填充模式](#填充模式)
- [RSA 非对称加密](#rsa-非对称加密)
- [ECC 椭圆曲线加密](#ecc-椭圆曲线加密)
- [DH 密钥交换](#dh-密钥交换)
- [哈希算法](#哈希算法)
- [HMAC](#hmac)
- [国密算法](#国密算法)
- [许可证](#许可证)

## 特性

- ✅ 完整的 AES 对称加密支持（CBC/GCM/CFB/CTR/ECB）
- ✅ 12 种填充模式支持
- ✅ RSA 非对称加密
- ✅ ECC 椭圆曲线加密
- ✅ DH 密钥交换
- ✅ 多种哈希算法（MD5/SHA1/SHA256/SHA512/SM3）
- ✅ HMAC 消息认证码
- ✅ 国密算法支持（SM2/SM3/SM4/SM7/SM9）
- ✅ 完整的测试覆盖

## 安装

```bash
go get eccode
```

## AES 对称加密

AES（Advanced Encryption Standard）是一种广泛使用的对称加密算法。

### 基本用法

```go
package main

import (
    "fmt"
    "eccode/aes"
)

func main() {
    // 创建 AES 实例（256 位）
    aesCipher := aes.NewAES(256)

    // 生成随机密钥
    key, _ := aesCipher.GenerateKey()

    // 使用 GCM 模式加密（推荐）
    plaintext := "Hello, AES!"
    ciphertext, _ := aesCipher.EncryptWithGCM(plaintext)

    // 使用 GCM 模式解密
    decrypted, _ := aesCipher.DecryptWithGCM(ciphertext)

    fmt.Println(decrypted) // Output: Hello, AES!
}
```

### 使用固定密钥

```go
// 使用 16 字节密钥（AES-128）
key := []byte("1234567890123456")
aesCipher, _ := aes.NewAESWithKey(key)

ciphertext, _ := aesCipher.EncryptWithGCM("Hello!")
decrypted, _ := aesCipher.DecryptWithGCM(ciphertext)
```

### 从字符串生成密钥

```go
aesCipher := aes.NewAES(256)
aesCipher.GenerateKeyFromString("my_password")

ciphertext, _ := aesCipher.EncryptWithGCM("Hello!")
decrypted, _ := aesCipher.DecryptWithGCM(ciphertext)
```

### 加密模式

#### GCM 模式（推荐）

GCM（Galois/Counter Mode）提供认证加密，同时保证机密性和完整性。

```go
ciphertext, _ := aesCipher.EncryptWithGCM(plaintext)
decrypted, _ := aesCipher.DecryptWithGCM(ciphertext)
```

#### CBC 模式

CBC（Cipher Block Chaining）模式，需要 IV。

```go
ciphertext, _ := aesCipher.EncryptWithCBC(plaintext)
decrypted, _ := aesCipher.DecryptWithCBC(ciphertext)
```

#### CFB 模式

CFB（Cipher Feedback）模式。

```go
ciphertext, _ := aesCipher.EncryptWithCFB(plaintext)
decrypted, _ := aesCipher.DecryptWithCFB(ciphertext)
```

#### CTR 模式

CTR（Counter）模式，可以并行加密。

```go
ciphertext, _ := aesCipher.EncryptWithCTR(plaintext)
decrypted, _ := aesCipher.DecryptWithCTR(ciphertext)
```

#### ECB 模式（不推荐）

ECB（Electronic Codebook）模式，**不安全，不推荐使用**。

```go
ciphertext, _ := aesCipher.EncryptWithECB(plaintext)
decrypted, _ := aesCipher.DecryptWithECB(ciphertext)
```

### 支持的密钥长度

- AES-128: 16 字节密钥
- AES-192: 24 字节密钥
- AES-256: 32 字节密钥

## 填充模式

该库支持 12 种填充模式，用于将数据填充到块大小的倍数。

### 填充模式列表

| 填充模式 | 描述 | 格式 |
|---------|------|------|
| **NoPadding** | 不填充，要求数据长度是块大小的倍数 | 原始数据 |
| **ZeroPadding** | 用 0x00 填充 | 数据 \| 0x00...0x00 |
| **PKCS5Padding** | PKCS#5 填充 | 数据 \| 0x0N...0x0N |
| **PKCS7Padding** | PKCS#7 填充（推荐） | 数据 \| 0x0N...0x0N |
| **X923Padding** | ANSI X9.23 填充 | 数据 \| 0x00...0x00 \| 长度 |
| **ISO10126Padding** | ISO/IEC 10126 填充 | 数据 \| 随机...随机 \| 长度 |
| **ISO97971Padding** | ISO/IEC 9797-1 填充 | 数据 \| 0x80 \| 0x00...0x00 |
| **ISO7816_4Padding** | ISO/IEC 7816-4 填充 | 数据 \| 0x80 \| 0x00...0x00 |
| **PBOC2Padding** | 中国人民银行 PBOC 2.0 | 数据 \| 0x80 \| 0x00...0x00 |
| **TBCPadding** | TBC 交替填充 | 数据 \| 0x80\|0x7F\|0x80... |
| **PKCS1Padding** | PKCS#1 v1.5 填充 | 0x00\|0x02\|非零\|0x00\|数据 |

### 使用自定义填充模式

```go
import (
    "eccode/aes"
)

// 创建带自定义填充的加密实例
key := []byte("1234567890123456")
aesCipher, _ := aes.NewAESWithKey(key)

// 使用 PKCS7 填充 + CBC 模式
ciphertext, _ := aesCipher.EncryptWithCBCAndPadding(
    "Hello",
    aes.PaddingPKCS7Padding,
)

decrypted, _ := aesCipher.DecryptWithCBCAndPadding(
    ciphertext,
    aes.PaddingPKCS7Padding,
)
```

### 直接使用填充工具

```go
import (
    "eccode/aes"
)

padding := aes.NewPadding()
data := []byte("Hello")

// 填充
padded, _ := padding.Pad(data, 16, aes.PaddingPKCS7Padding)

// 去填充
unpadded, _ := padding.Unpad(padded, aes.PaddingPKCS7Padding)
```

### 填充模式说明

#### PKCS5Padding / PKCS7Padding（推荐）

最常用的填充方式，填充值为填充长度。

```
原始数据: Hello (5 字节)
块大小: 16 字节
填充后: Hello 0x0B 0x0B 0x0B 0x0B 0x0B 0x0B 0x0B 0x0B 0x0B 0x0B
                              ├──────── 11 字节 0x0B ────────┤
```

#### ZeroPadding

使用 0x00 填充。

```
原始数据: Hello (5 字节)
块大小: 16 字节
填充后: Hello 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00
```

#### ISO97971Padding / PBOC2Padding

先加 0x80，再用 0x00 填充。

```
原始数据: Hello (5 字节)
块大小: 16 字节
填充后: Hello 0x80 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00
                ↑
              分隔符
```

#### TBCPadding

1 和 0 交替填充。

```
原始数据: Hello (5 字节)
块大小: 8 字节
填充后: Hello 0x80 0x7F 0x80
                  ↑    ↑    ↑
              0x80 0x7F 0x80
```

## RSA 非对称加密

RSA 是一种非对称加密算法，使用公钥加密，私钥解密。

```go
import (
    "eccode/rsa"
)

// 生成密钥对
privateKey, publicKey, _ := rsa.GenerateKeyPair(2048)

// 加密
plaintext := []byte("Hello, RSA!")
ciphertext, _ := rsa.EncryptWithPublicKey(plaintext, publicKey)

// 解密
decrypted, _ := rsa.DecryptWithPrivateKey(ciphertext, privateKey)

fmt.Println(string(decrypted))
```

## ECC 椭圆曲线加密

ECC（Elliptic Curve Cryptography）是一种基于椭圆曲线数学的公钥密码学方法。

```go
import (
    "eccode/ecc"
)

// 生成密钥对
privateKey, publicKey, _ := ecc.GenerateKeyPair()

// 加密
plaintext := []byte("Hello, ECC!")
ciphertext, _ := ecc.Encrypt(plaintext, publicKey)

// 解密
decrypted, _ := ecc.Decrypt(ciphertext, privateKey)

fmt.Println(string(decrypted))
```

## DH 密钥交换

Diffie-Hellman 密钥交换协议，用于在不安全的信道上安全地交换密钥。

```go
import (
    "eccode/dh"
)

// 生成 DH 参数
params := dh.GenerateParameters()

// 双方生成密钥对
privateKey1, publicKey1 := dh.GenerateKeyPair(params)
privateKey2, publicKey2 := dh.GenerateKeyPair(params)

// 计算共享密钥
sharedSecret1 := dh.ComputeSharedSecret(privateKey1, publicKey2)
sharedSecret2 := dh.ComputeSharedSecret(privateKey2, publicKey1)

// 双方计算的共享密钥相同
fmt.Println(hex.EncodeToString(sharedSecret1) == hex.EncodeToString(sharedSecret2)) // true
```

## 哈希算法

支持多种哈希算法，用于数据完整性校验和密码存储。

```go
import (
    "eccode/hash"
)

// MD5
md5Hash := hash.MD5("Hello")
fmt.Println(hex.EncodeToString(md5Hash))

// SHA1
sha1Hash := hash.SHA1("Hello")
fmt.Println(hex.EncodeToString(sha1Hash))

// SHA256
sha256Hash := hash.SHA256("Hello")
fmt.Println(hex.EncodeToString(sha256Hash))

// SHA512
sha512Hash := hash.SHA512("Hello")
fmt.Println(hex.EncodeToString(sha512Hash))

// SM3（国密）
sm3Hash := hash.SM3("Hello")
fmt.Println(hex.EncodeToString(sm3Hash))
```

### 使用哈希实例

```go
import (
    "eccode/hash"
)

// 创建哈希实例
h := hash.NewHash()

// 计算各种哈希
md5Hash := h.ComputeMD5("Hello")
sha256Hash := h.ComputeSHA256("Hello")

fmt.Println(hex.EncodeToString(sha256Hash))
```

## HMAC

HMAC（Hash-based Message Authentication Code）基于哈希的消息认证码。

```go
import (
    "eccode/hmac"
)

// 创建 HMAC 实例
hmac := hmac.NewHMAC("secret_key")

// 计算 HMAC
data := []byte("Hello, HMAC!")
signature := hmac.Compute(data, hmac.SHA256)

// 验证 HMAC
isValid := hmac.Verify(data, signature, hmac.SHA256)
fmt.Println(isValid) // true
```

### 支持的哈希算法

- HMAC-MD5
- HMAC-SHA1
- HMAC-SHA256
- HMAC-SHA512
- HMAC-SM3

## 国密算法

该库支持中国国家密码管理局发布的国密算法。

### SM2（椭圆曲线公钥密码）

SM2 是基于椭圆曲线的非对称加密算法，类似 ECC。

```go
import (
    "eccode/gmsm"
)

// 生成密钥对
privateKey, publicKey, _ := gmsm.GenerateSM2KeyPair()

// 加密
plaintext := []byte("Hello, SM2!")
ciphertext, _ := gmsm.SM2Encrypt(plaintext, publicKey)

// 解密
decrypted, _ := gmsm.SM2Decrypt(ciphertext, privateKey)

fmt.Println(string(decrypted))
```

### SM3（哈希算法）

SM3 是国密哈希算法，输出 256 位。

```go
import (
    "eccode/hash"
)

sm3Hash := hash.SM3("Hello, SM3!")
fmt.Println(hex.EncodeToString(sm3Hash))
```

### SM4（分组密码）

SM4 是国密对称加密算法，分组大小 128 位，密钥长度 128 位。

```go
import (
    "eccode/gmsm"
)

// 生成密钥
key := []byte("1234567890123456")

// 加密
plaintext := []byte("Hello, SM4!")
ciphertext, _ := gmsm.SM4Encrypt(plaintext, key)

// 解密
decrypted, _ := gmsm.SM4Decrypt(ciphertext, key)

fmt.Println(string(decrypted))
```

### SM7 / SM9

```go
import (
    "eccode/gmsm"
)

// SM7 和 SM9 的具体使用方法请参考相关文档
// SM7: 适用于资源受限环境的分组密码
// SM9: 基于身份的密码算法
```

## 安全建议

1. **使用 GCM 模式**：GCM 提供认证加密，优于纯加密模式
2. **避免 ECB 模式**：ECB 模式不安全，容易受到模式攻击
3. **使用安全的填充**：PKCS7 是最常用和安全的填充方式
4. **密钥管理**：妥善保管密钥，不要硬编码在代码中
5. **使用现代算法**：优先使用 AES-256、SHA-256、SM3 等现代算法

## 测试

运行测试：

```bash
# 运行所有测试
go test ./...

# 运行特定包的测试
go test ./aes/...
go test ./rsa/...
go test ./ecc/...
go test ./hash/...
go test ./hmac/...
go test ./gmsm/...

# 运行带详细输出的测试
go test -v ./...

# 运行特定测试
go test -run TestPaddingModes ./aes/...
```

## 示例

所有包都包含完整的示例代码：

```go
// 查看 AES 示例
go doc eccode/aes.Example

// 运行示例
go test ./aes/ -run Example
```

## 贡献

欢迎提交 Issue 和 Pull Request！

## 许可证

MIT License
