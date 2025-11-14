# TLCP 协议栈性能测试框架

全面的 TLCP（Transport Layer Cryptography Protocol，传输层密码协议 GB/T 38636-2020）协议栈性能测试框架，用于对比评估主流国密 TLS 实现的性能表现。

## 📊 测试覆盖

本框架对以下三个主流 TLCP 协议栈进行全面性能测试：

- **[GmSSL](https://github.com/guanzhi/GmSSL)** - 北京大学开源的国密算法库
- **[Tongsuo](https://github.com/Tongsuo-Project/Tongsuo)** - 蚂蚁集团支持的密码学算法库
- **[openHiTLS](https://openhitls.net)** - 高效、敏捷的开源密码学和传输层安全 SDK，支持国密算法和 TLCP 协议

### 测试项目

1. **密码算法性能**
   - SM4 CBC/GCM 加密/解密
   - SM3 哈希
   - SM2 签名/验签

2. **TLCP 协议性能**
   - 握手性能（4种密码套件）
   - 数据传输吞吐量（4种密码套件）

3. **资源占用分析**
   - 内存占用（RSS、峰值）

### 支持的密码套件

- `ECDHE-SM2-SM4-GCM-SM3` (0xe051)
- `ECDHE-SM2-SM4-CBC-SM3` (0xe011)
- `ECC-SM2-SM4-GCM-SM3` (0xe053)
- `ECC-SM2-SM4-CBC-SM3` (0xe013)

## 🚀 快速开始

### 一键运行

```bash
# 1. 克隆本仓库
git clone <repository-url>
cd <project-directory>

# 2. 拉取代码、编译、生成证书（一键完成）
python3 build.py --all

# 3. 运行性能测试
./run_all_tests.sh

# 4. 查看测试报告（文件名包含平台和汇编优化信息）
cat PERFORMANCE_REPORT_*.md
```

## 📖 详细使用

### build.py 构建脚本

`build.py` 是统一的构建入口，支持以下操作：

#### 1. 克隆协议栈代码

```bash
python3 build.py --clone
```

这会自动克隆以下仓库：
- GmSSL (https://github.com/guanzhi/GmSSL.git)
- Tongsuo (https://github.com/Tongsuo-Project/Tongsuo.git)
- openHiTLS (https://gitcode.com/openhitls/openhitls.git，使用 `--recurse-submodules` 拉取子模块)

#### 2. 编译协议栈

```bash
# 默认编译（推荐 - 自动启用汇编优化）
python3 build.py --build

# 编译单个协议栈（默认启用汇编优化）
python3 build.py --build --stack gmssl
python3 build.py --build --stack tongsuo
python3 build.py --build --stack openhitls

# 使用纯 C 实现编译（关闭汇编优化）
python3 build.py --build --no-asm
```

**各协议栈构建命令对照表**：

| 协议栈 | 配置命令 | 编译命令 | 汇编优化说明 |
|--------|----------|----------|--------------|
| **GmSSL** | `cmake ..` (纯C，默认) | `cmake --build . -j4` | CMake默认全部关闭<br/>x86_64: 纯C (推荐)<br/>ARM64: 可启用汇编 |
| **Tongsuo** | `./config enable-ntls` (默认)<br/>`./config enable-ntls no-asm` (纯C) | `make -j4` | 自动检测平台<br/>ARM64: SM4✅ SM3✅<br/>x86_64: 纯C<br/>SM2: 全平台纯C |
| **OpenHiTLS** | `python3 configure.py --enable ... --asm_type x8664` (汇编)<br/>`python3 configure.py --enable ...` (纯C) | `cmake .. && make -j4` | 通过 `--asm_type` 控制<br/>x86_64: SM4✅ SM3✅ SM2✅<br/>ARM: SM4✅ SM3✅ SM2✅ |

**注意事项**：
- **默认行为**：build.py 默认启用汇编优化（除 GmSSL x86_64），自动检测平台并使用对应的汇编实现
- **GmSSL**: x86_64 使用纯C（汇编有符号冲突问题），ARM64 可启用 SM2/SM3/SM4 汇编
- **Tongsuo**: `./config` 自动检测平台。ARM64 平台有 SM4 和 SM3 汇编，x86_64 平台无国密汇编，SM2 在所有平台均为纯 C
- **OpenHiTLS**: 默认启用全部汇编优化（x86_64: SM4✅ SM3✅ SM2✅），使用 `--no-asm` 切换到纯 C 实现
- **OpenHiTLS 克隆注意**：必须使用 `--recurse-submodules` 参数（build.py 已自动处理）

更多详细配置说明请参考下方"汇编优化说明"章节。

#### 3. 生成测试证书

```bash
python3 build.py --certs
```

生成 TLCP 双证书体系所需的所有证书文件（CA、服务端签名/加密证书、客户端签名/加密证书）。

#### 4. 一键完成所有步骤

```bash
python3 build.py --all
```

等同于依次执行：`--clone` → `--build` → `--certs`

#### 5. 清理编译产物

```bash
# 清理编译产物（保留源代码）
python3 build.py --clean

# 完全清理（包括源代码）
python3 build.py --clean-all
```

### 运行测试

```bash
./run_all_tests.sh
```

测试脚本会：
1. 运行所有密码算法性能测试
2. 运行所有密码套件的 TLCP 握手测试
3. 运行所有密码套件的 TLCP 吞吐测试
4. 自动生成完整的性能对比报告

测试结果保存在：
- `results/` - 原始测试输出
- `PERFORMANCE_REPORT_{platform}_{asm}.md` - 完整性能对比报告
  - 示例: `PERFORMANCE_REPORT_x86_64_asm.md`, `PERFORMANCE_REPORT_aarch64_noasm.md`

## 📁 目录结构

```
perf/
├── README.md                    # 本文件
├── build.py                     # 统一构建脚本
├── run_all_tests.sh            # 测试执行脚本
├── GmSSL/                      # GmSSL 源代码（自动克隆）
├── Tongsuo/                    # Tongsuo 源代码（自动克隆）
├── openHiTLS/                  # OpenHiTLS 源代码（自动克隆）
├── certs/                      # 测试证书（自动生成）
│   ├── ca.crt                  # CA 证书
│   ├── server_sign.*           # 服务端签名证书/密钥
│   ├── server_enc.*            # 服务端加密证书/密钥
│   ├── client_sign.*           # 客户端签名证书/密钥
│   └── client_enc.*            # 客户端加密证书/密钥
├── test_programs/              # 测试程序
│   ├── common/                 # 公共测试工具库
│   ├── gmssl/                  # GmSSL 测试程序
│   ├── tongsuo/                # Tongsuo 测试程序
│   ├── openhitls/              # OpenHiTLS 测试程序
│   └── generate_report.py      # 报告生成脚本
└── results/                    # 测试结果（自动生成）
    ├── gmssl/
    ├── tongsuo/
    └── openhitls/
```

## 🌍 跨平台支持

本测试框架支持多种 CPU 架构，并能**自动检测平台**并生成相应的配置：

### 支持的平台

- **x86_64 / amd64**: Intel/AMD 64位处理器
- **aarch64 / ARM64**: 64位 ARM 处理器
- **armv7l**: 32位 ARM 处理器

### 动态平台检测

构建脚本会自动检测当前平台架构，并根据平台生成准确的汇编优化配置：

```bash
python3 build.py --build
# 自动检测平台：x86_64, aarch64, 或 armv7l
# 根据平台生成对应的 build_config.json
```

生成的 `build_config.json` 包含：
- 当前平台架构
- 各协议栈在该平台上的汇编优化状态（SM4/SM3/SM2）
- 构建时间戳

**示例配置**（x86_64 平台）：
```json
{
  "gmssl": {
    "sm4_asm": false,
    "sm3_asm": false,
    "sm2_asm": true
  },
  "tongsuo": {
    "sm4_asm": false,
    "sm3_asm": false,
    "sm2_asm": false
  },
  "openhitls": {
    "sm4_asm": true,
    "sm3_asm": true,
    "sm2_asm": true
  },
  "platform": "x86_64",
  "build_timestamp": "2025-11-14T11:15:52.900737"
}
```

### 不同平台的汇编优化差异

| 协议栈 | x86_64 | ARM64 (aarch64) | ARM32 (armv7l) |
|--------|--------|----------------|---------------|
| **GmSSL** | 纯C (默认) | SM2✅ SM3✅ SM4✅ | 无汇编 |
| **Tongsuo** | 纯C | SM4✅ SM3✅ | 无汇编 |
| **OpenHiTLS** | SM4✅ SM3✅ SM2✅ | SM4✅ SM3✅ SM2✅ | SM4✅ SM3✅ SM2✅ |

**说明**：
- **GmSSL**: x86_64 默认使用纯C（汇编有符号冲突），ARM64支持全部汇编(SM2/SM3/SM4)
- **Tongsuo**: 仅ARM64有国密汇编(SM4/SM3)，x86_64全部纯C，SM2在所有平台都是纯C
- **OpenHiTLS**: 全平台全算法支持汇编优化

## ⚙️ 汇编优化说明

**重要**：汇编优化对性能有显著影响（5-10倍差距），测试结果会在报告中明确标注各协议栈的优化状态。

**动态配置**：从 v1.1 开始，汇编优化配置不再硬编码，而是根据实际构建平台动态生成。

### 各协议栈汇编优化支持情况

#### GmSSL

**重要**: GmSSL 的 CMakeLists.txt 中所有汇编选项默认为 OFF，需要显式启用！

| 算法 | x86_64 汇编 | ARM64 汇编 | 说明 |
|------|-------------|-----------|------|
| **SM4** | ⚠️ 可选 | ✅ 可选 | x86_64: ENABLE_SM4_AESNI (性能反降，不建议)<br/>ARM64: ENABLE_SM4_ARM64 (性能提升) |
| **SM3** | ⚠️ 可选 | ✅ 可选 | x86_64: ENABLE_SM3_SSE<br/>ARM64: ENABLE_SM3_ARM64 |
| **SM2** | ✅ 可选 | ✅ 可选 | x86_64: ENABLE_SM2_AMD64 (sm2_z256_amd64.S)<br/>ARM64: ENABLE_SM2_ARM64 (sm2_z256_arm64.S) |
| **SM9** | ✅ 可选 | ✅ 可选 | x86_64: ENABLE_SM9_AMD64<br/>ARM64: ENABLE_SM9_ARM64 |

**文件位置**: `GmSSL/src/sm2_z256_amd64.S`, `GmSSL/src/sm2_z256_arm64.S`, `GmSSL/src/sm3_arm64.c`, `GmSSL/src/sm4_arm64.c`

**构建命令**:

```bash
# 进入 GmSSL 目录
cd GmSSL
mkdir -p build && cd build

# 方式一：默认配置（纯 C 实现，所有汇编选项默认OFF）
cmake ..

# 方式二：x86_64 启用 SM2 汇编（推荐）
cmake .. -DENABLE_SM2_AMD64=ON

# 方式三：ARM64 启用全部国密汇编（推荐）
cmake .. -DENABLE_SM2_ARM64=ON -DENABLE_SM3_ARM64=ON -DENABLE_SM4_ARM64=ON

# 方式四：x86_64 启用 SM4 AESNI（不推荐，性能反降）
cmake .. -DENABLE_SM4_AESNI=ON

# 编译
cmake --build . -j4
```

**build.py 使用**:
```bash
# 默认配置（推荐）
python3 build.py --build --stack gmssl
# x86_64: 使用纯 C 实现（默认，避免符号冲突）
# ARM64: 自动添加 -DENABLE_SM2_ARM64=ON -DENABLE_SM3_ARM64=ON -DENABLE_SM4_ARM64=ON

# 纯 C 实现（所有平台）
python3 build.py --build --stack gmssl --no-asm
```

**x86_64 说明**：
- GmSSL 在 x86_64 Linux 上有汇编符号前缀冲突（`ENABLE_ASM_UNDERSCORE_PREFIX`）
- 默认使用纯 C 实现以避免链接错误
- ARM64 平台没有此问题，可正常使用汇编优化

#### Tongsuo

| 算法 | x86_64 汇编 | ARM64 汇编 | 说明 |
|------|-------------|-----------|------|
| **SM4** | ❌ 无 | ✅ 有 | 仅有 ARM64 汇编（sm4-armv8.S），x86_64 使用纯 C 实现 |
| **SM3** | ❌ 无 | ✅ 有 | 仅有 ARM64 汇编（sm3-armv8.S），x86_64 使用纯 C 实现 |
| **SM2** | ❌ 无 | ❌ 无 | 所有平台均使用纯 C 实现（ecp_sm2p256.c），使用 128-bit GCC 整数优化 |
| **AES/SHA** | ✅ 有 | ✅ 有 | 继承自 OpenSSL 的 AES-NI、SHA-NI 等优化 |

**文件位置**:
- SM4: `Tongsuo/crypto/sm4/asm/sm4-armv8.pl` → 生成 `sm4-armv8.S`
- SM3: `Tongsuo/crypto/sm3/asm/sm3-armv8.pl` → 生成 `sm3-armv8.S`
- SM2: `Tongsuo/crypto/sm2/*.c`（纯 C），`Tongsuo/crypto/ec/ecp_sm2p256.c`

**构建命令**:

```bash
# 进入 Tongsuo 目录
cd Tongsuo

# 方式一：默认配置（自动检测平台，启用可用的汇编优化）
./config enable-ntls

# 方式二：禁用所有汇编优化（纯 C 实现）
./config enable-ntls no-asm

# 编译
make -j4
```

**build.py 使用**:
```bash
# 默认配置（推荐 - 自动检测平台并启用对应汇编）
python3 build.py --build --stack tongsuo
# ARM64 会自动启用 SM4 和 SM3 汇编

# 纯 C 实现（关闭所有汇编优化）
python3 build.py --build --stack tongsuo --no-asm
```

**说明**：
- Tongsuo 的 `./config` 脚本会**自动检测平台架构**
- **ARM64 平台**：自动启用 SM4 和 SM3 汇编优化
- **x86_64 平台**：无国密算法汇编，使用纯 C 实现
- **SM2 算法**：所有平台都使用纯 C 实现（ecp_sm2p256.c）
- 汇编优化完全由 Configure 脚本自动控制，无需手动指定

#### openHiTLS

| 算法 | x86_64 汇编 | ARM 汇编 | 说明 |
|------|-------------|----------|------|
| **SM4** | ✅ 有 | ✅ 有 | ARMv8 和 x86_64 平台的高性能汇编优化 |
| **SM3** | ✅ 有 | ✅ 有 | x86_64/ARMv7/ARMv8 都有汇编优化 |
| **SM2** | ✅ 有 | ✅ 有 | 椭圆曲线算法优化 |
| **AES** | ✅ 有 | ✅ 有 | 支持 AES-NI 硬件加速 |
| **ChaCha20** | ✅ 有 | ✅ 有 | 高性能流密码优化 |

**文件位置**:
- `openHiTLS/crypto/sm4/src/asm/crypt_sm4_x86_64.S`
- `openHiTLS/crypto/sm4/src/asm/crypt_sm4_modes_x86_64.S`
- `openHiTLS/crypto/sm4/src/asm/crypt_sm4_armv8.S`
- `openHiTLS/crypto/sm3/src/asm/sm3_x86_64.s`
- `openHiTLS/crypto/sm3/src/asm/sm3_armv7.S`
- `openHiTLS/crypto/sm3/src/asm/sm3_armv8.S`

**构建命令**:

```bash
# 克隆代码（注意：必须使用 --recurse-submodules）
git clone --recurse-submodules https://gitcode.com/openhitls/openhitls.git
cd openhitls

# 创建构建目录
mkdir -p build && cd build

# 方式一：纯 C 实现（默认，不启用汇编）
python3 ../configure.py --enable hitls_bsl hitls_crypto hitls_tls hitls_pki hitls_auth \
    --lib_type static --bits 64 --system linux

# 方式二：启用 x86_64 汇编优化（推荐）
python3 ../configure.py --enable hitls_bsl hitls_crypto hitls_tls hitls_pki hitls_auth \
    --lib_type static --bits 64 --system linux --asm_type x8664

# 方式三：启用 ARMv8 汇编优化
python3 ../configure.py --enable hitls_bsl hitls_crypto hitls_tls hitls_pki hitls_auth \
    --lib_type static --bits 64 --system linux --asm_type armv8

# 生成构建脚本并编译
cmake ..
make -j4
```

说明：
- **必须使用 `--recurse-submodules`**：OpenHiTLS 依赖子模块（如 Secure_C 库），否则编译会失败
- 汇编优化通过 `--asm_type` 参数控制：
  - 不指定 `--asm_type`：使用纯 C 实现（默认）
  - `--asm_type x8664`：启用 x86_64 汇编优化（SM4/SM3/SM2 全部汇编）
  - `--asm_type armv8`：启用 ARMv8 汇编优化
  - `--asm_type armv7`：启用 ARMv7 汇编优化
- **性能差异显著**：汇编版本性能可提升 5-10 倍

**build.py 使用**:
```bash
# 默认：启用汇编优化（自动检测平台并使用对应的 --asm_type）
python3 build.py --build --stack openhitls

# 纯 C 实现（关闭所有汇编优化）
python3 build.py --build --stack openhitls --no-asm
```

**项目特点**:
- 高度模块化架构，支持特性裁剪
- 针对国密算法在 ARMv8 和 x86_64 平台的性能优化
- 支持 TLS 1.3、TLCP/DTLCP、TLS 1.2 等多种协议
- 官方网站：https://openhitls.net
- 代码仓库：https://gitcode.com/openhitls/openhitls


## 🔧 高级用法

### 测试程序编译系统

测试程序使用多级 Makefile 系统，确保正确的依赖关系和编译顺序：

```bash
cd test_programs

# 查看可用的编译目标
make info

# 编译所有测试程序（推荐）
make all

# 只编译 common 库
make common

# 编译单个协议栈的测试程序
make gmssl      # 编译 GmSSL 测试程序
make tongsuo    # 编译 Tongsuo 测试程序
make openhitls  # 编译 OpenHiTLS 测试程序

# 清理所有编译产物
make clean
```

**编译顺序说明**：
1. `common/` - 首先编译公共测试工具库 `libtest_utils.a`
2. `gmssl/`, `tongsuo/`, `openhitls/` - 依赖 common 库，自动确保 common 先编译

**依赖关系**：
- 所有协议栈的测试程序都依赖 `common/libtest_utils.a`
- 顶层 Makefile 自动管理编译顺序
- 子目录 Makefile 会自动触发 common 编译（如果需要）

### 自定义编译选项

可以通过修改 `build.py` 中的编译配置来调整各协议栈的编译选项。

### 单独编译某个协议栈

```bash
# 只编译 GmSSL
python3 build.py --build --stack gmssl

# 只编译 Tongsuo
python3 build.py --build --stack tongsuo

# 只编译 OpenHiTLS
python3 build.py --build --stack openhitls
```

### 单独运行某个测试

```bash
# 进入测试目录
cd test_programs/gmssl

# 设置库路径
export LD_LIBRARY_PATH=../../GmSSL/build/bin:$LD_LIBRARY_PATH

# 运行单个测试（例如：100次握手，使用密码套件 e051）
./test_tlcp_handshake 100 e051
```

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！

## 🙏 致谢

感谢以下项目和开发者：
- [GmSSL](https://github.com/guanzhi/GmSSL) - 关志教授团队
- [Tongsuo](https://github.com/Tongsuo-Project/Tongsuo) - 蚂蚁集团
- [openHiTLS](https://openhitls.net) - openHiTLS 开源社区

---

**注意**：本测试框架仅用于性能对比研究，不构成任何安全性评估或推荐。在生产环境中使用密码库前，请进行充分的安全评估。
