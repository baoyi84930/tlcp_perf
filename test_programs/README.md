# TLCP 协议栈性能测试程序

本目录包含所有 TLCP 协议栈性能测试程序的源代码和编译系统。

## 目录结构

```
test_programs/
├── Makefile                    # 顶层 Makefile（统一入口）
├── README.md                   # 本文档
├── common/                     # 公共测试工具库
│   ├── Makefile
│   ├── test_utils.c
│   ├── test_utils.h
│   └── libtest_utils.a        # 编译生成的静态库
├── gmssl/                      # GmSSL 测试程序
│   ├── Makefile
│   ├── test_crypto.c          # 密码算法性能测试
│   ├── test_tlcp_handshake.c  # TLCP 握手性能测试
│   └── test_tlcp_throughput.c # TLCP 吞吐量测试
├── tongsuo/                    # Tongsuo 测试程序
│   ├── Makefile
│   ├── test_crypto.c
│   ├── test_tlcp_handshake.c
│   └── test_tlcp_throughput.c
├── openhitls/                  # OpenHiTLS 测试程序
│   ├── Makefile
│   ├── test_crypto.c
│   ├── test_tlcp_handshake.c
│   └── test_tlcp_throughput.c
└── generate_report.py          # 性能报告生成脚本
```

## 测试程序说明

### 1. test_crypto.c - 密码算法性能测试

测试以下国密算法的性能：
- **SM4 CBC 加密/解密**: 测试吞吐量 (MB/s)
- **SM4 GCM 加密/解密**: 测试 AEAD 模式吞吐量 (MB/s)
- **SM3 哈希**: 测试哈希计算速度 (MB/s)
- **SM2 签名**: 测试签名速度 (signs/s)
- **SM2 验签**: 测试验签速度 (verifies/s)

### 2. test_tlcp_handshake.c - TLCP 握手性能测试

测试 TLCP 协议握手性能，支持多种密码套件：
- `ECDHE-SM2-SM4-GCM-SM3` (0xe051)
- `ECDHE-SM2-SM4-CBC-SM3` (0xe011)
- `ECC-SM2-SM4-GCM-SM3` (0xe053)
- `ECC-SM2-SM4-CBC-SM3` (0xe013)

测量指标：
- 握手次数/秒 (handshakes/s)
- 单次握手延迟 (ms)
- 握手过程内存占用 (RSS)

### 3. test_tlcp_throughput.c - 数据传输吞吐测试

测试通过 TLCP 加密连接传输数据的吞吐量：

测量指标：
- 数据传输吞吐量 (MB/s)
- 加密/解密开销
- 内存占用

## 编译系统

### 多级 Makefile 架构

测试程序采用多级 Makefile 设计，确保正确的编译顺序和依赖关系：

```
顶层 Makefile (test_programs/)
    |
    ├── common/Makefile --> libtest_utils.a
    |
    ├── gmssl/Makefile (依赖 common)
    ├── tongsuo/Makefile (依赖 common)
    └── openhitls/Makefile (依赖 common)
```

### 编译方法

#### 推荐方式：使用顶层 Makefile

```bash
cd test_programs

# 查看可用目标
make info

# 编译所有测试程序（推荐）
make all

# 只编译 common 库
make common

# 只编译某个协议栈的测试
make gmssl      # 编译 GmSSL 测试程序
make tongsuo    # 编译 Tongsuo 测试程序
make openhitls  # 编译 OpenHiTLS 测试程序

# 清理所有编译产物
make clean
```

#### 使用 build.py 脚本

从项目根目录：

```bash
# 假设你在项目根目录
python3 build.py --build
```

#### 直接使用子目录 Makefile

```bash
# 编译 GmSSL 测试程序（会自动编译 common）
cd test_programs/gmssl
make

# 编译 Tongsuo 测试程序
cd test_programs/tongsuo
make

# 编译 OpenHiTLS 测试程序
cd test_programs/openhitls
make
```

### 依赖关系说明

- **所有测试程序都依赖 `common/libtest_utils.a`**
- 顶层 Makefile 自动管理编译顺序（common 先于其他）
- 子目录 Makefile 会自动触发 common 编译（如果需要）

## 运行测试

### 自动化测试（推荐）

使用顶层的测试脚本（从项目根目录）：

```bash
./run_all_tests.sh
```

这会自动运行所有测试并生成性能报告。

### 手动运行单个测试

#### 1. 密码算法性能测试

```bash
cd test_programs/gmssl
LD_LIBRARY_PATH=../../GmSSL/build/bin:$LD_LIBRARY_PATH ./test_crypto

cd ../tongsuo
LD_LIBRARY_PATH=../../Tongsuo:$LD_LIBRARY_PATH ./test_crypto

cd ../openhitls
LD_LIBRARY_PATH=../../openHiTLS/build:../../openHiTLS/platform/Secure_C/lib:$LD_LIBRARY_PATH ./test_crypto
```

#### 2. TLCP 握手性能测试

```bash
# GmSSL - 100 次握手，使用密码套件 e051
cd test_programs/gmssl
LD_LIBRARY_PATH=../../GmSSL/build/bin:$LD_LIBRARY_PATH ./test_tlcp_handshake 100 e051

# Tongsuo - 100 次握手，使用密码套件 e051
cd ../tongsuo
LD_LIBRARY_PATH=../../Tongsuo:$LD_LIBRARY_PATH ./test_tlcp_handshake 100 e051

# OpenHiTLS - 100 次握手，使用密码套件 e051
cd ../openhitls
LD_LIBRARY_PATH=../../openHiTLS/build:../../openHiTLS/platform/Secure_C/lib:$LD_LIBRARY_PATH ./test_tlcp_handshake 100 e051
```

支持的密码套件代码：
- `e051` - ECDHE-SM2-SM4-GCM-SM3
- `e011` - ECDHE-SM2-SM4-CBC-SM3
- `e053` - ECC-SM2-SM4-GCM-SM3
- `e013` - ECC-SM2-SM4-CBC-SM3

#### 3. 数据传输吞吐测试

```bash
# GmSSL - 传输 100MB 数据，使用密码套件 e051
cd test_programs/gmssl
LD_LIBRARY_PATH=../../GmSSL/build/bin:$LD_LIBRARY_PATH ./test_tlcp_throughput 100 e051

# Tongsuo
cd ../tongsuo
LD_LIBRARY_PATH=../../Tongsuo:$LD_LIBRARY_PATH ./test_tlcp_throughput 100 e051

# OpenHiTLS
cd ../openhitls
LD_LIBRARY_PATH=../../openHiTLS/build:../../openHiTLS/platform/Secure_C/lib:$LD_LIBRARY_PATH ./test_tlcp_throughput 100 e051
```

## 编译输出示例

```bash
$ cd test_programs
$ make all
======================================
Building common test utilities...
======================================
make -C common
gcc -Wall -Wextra -O2 -g -c test_utils.c -o test_utils.o
ar rcs libtest_utils.a test_utils.o

======================================
Building protocol stack tests...
======================================

Building gmssl tests...
gcc ... test_crypto.c ... -o test_crypto
gcc ... test_tlcp_handshake.c ... -o test_tlcp_handshake
gcc ... test_tlcp_throughput.c ... -o test_tlcp_throughput

Building tongsuo tests...
[编译 Tongsuo 测试程序]

Building openhitls tests...
[编译 OpenHiTLS 测试程序]

======================================
All test programs built successfully
======================================
```

## 维护指南

### 添加新的测试程序

1. 在对应目录下创建 `.c` 文件
2. 更新该目录的 Makefile，添加新目标：

```makefile
TARGETS = test_crypto test_tlcp_handshake test_tlcp_throughput test_new

test_new: test_new.c $(COMMON_LIB_FILE)
	$(CC) $(CFLAGS) $(STACK_INC) $(COMMON_INC) $< \
		$(STACK_LIB) $(COMMON_LIB) $(LDFLAGS) -o $@
```

3. 更新 `TARGETS` 变量以包含新程序

### 修改 common 库

1. 修改 `common/test_utils.c` 或 `test_utils.h`
2. 重新编译：

```bash
cd test_programs
make clean
make all
```

所有依赖 common 的测试程序都会重新链接。

## 常见问题

### Q: 为什么需要顶层 Makefile？

A: 顶层 Makefile 确保：
1. 编译顺序正确（common 先于其他）
2. 统一的编译入口
3. 便于集成到自动化脚本

### Q: 子目录可以独立编译吗？

A: 可以。每个子目录的 Makefile 都声明了对 common 的依赖，会自动触发 common 的编译。

### Q: 如何只重新编译某个测试程序？

A: 进入对应目录，删除可执行文件，然后 make：

```bash
cd test_programs/gmssl
rm test_crypto
make test_crypto
```

### Q: 编译时找不到库文件怎么办？

A: 确保先编译了对应的协议栈（在项目根目录执行）：

```bash
python3 build.py --build
```

## 测试结果

测试结果会输出到 `../results/` 目录：

```
results/
├── gmssl/
│   ├── crypto.txt
│   ├── tlcp_handshake.txt
│   └── tlcp_throughput.txt
├── tongsuo/
│   ├── crypto.txt
│   ├── tlcp_handshake.txt
│   └── tlcp_throughput.txt
└── openhitls/
    ├── crypto.txt
    ├── tlcp_handshake.txt
    └── tlcp_throughput.txt
```

使用 `generate_report.py` 生成统一的性能对比报告。

## 注意事项

1. **编译顺序**: `build.py` 会自动处理编译顺序
2. **证书准备**: TLCP 测试需要双证书体系（签名证书+加密证书）
3. **库路径**: 运行时需要设置 `LD_LIBRARY_PATH`
4. **测试环境**: 建议在测试时关闭其他应用，减少干扰
5. **多次测试**: 建议每个测试重复 3-5 次，取平均值

---

**维护者**: TLCP Performance Testing Team
**最后更新**: 2025-11-14
