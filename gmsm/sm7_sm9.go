package gmsm

// SM7Cipher SM7 流密码算法
// 注意：SM7 算法规范未公开，主要用于物联网、移动终端等场景
// 通常在硬件芯片中实现，暂无官方的纯软件开源实现
type SM7Cipher struct {
	// 占位：SM7 硬件实现的接口
}

// NewSM7 创建 SM7 实例
func NewSM7() *SM7Cipher {
	return &SM7Cipher{}
}

// SM9 SM9 标识密码算法
// 注意：SM9 是基于身份的密码算法，无需公钥证书
// 需要专门的密钥生成中心（KGC）
// 实现复杂，需要额外的密钥管理系统支持
type SM9 struct {
	// 占位：SM9 实现的接口
	// 包括：
	// - SM9 密钥封装（KEM）
	// - SM9 数字签名
	// - SM9 密钥协商
	// - SM9 加密/解密
}

// NewSM9 创建 SM9 实例
func NewSM9() *SM9 {
	return &SM9{}
}

// SM1 SM1 分组密码算法
// 注意：SM1 仅在硬件中实现，无公开规范，不支持软件实现
type SM1 struct {
	// 占位：SM1 硬件实现的接口
}

// NewSM1 创建 SM1 实例
func NewSM1() *SM1 {
	return &SM1{}
}
