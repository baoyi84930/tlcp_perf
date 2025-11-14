#!/bin/bash

################################################################################
# TLCP协议栈性能测试 - 主测试脚本
#
# 此脚本自动运行所有协议栈的性能测试并生成完整报告
################################################################################

set -e  # Exit on error

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$SCRIPT_DIR"
TEST_DIR="$BASE_DIR/test_programs"
RESULTS_DIR="$BASE_DIR/results"
# Report filename will be generated dynamically by generate_report.py
# based on platform and assembly optimization status

# 定义要测试的密码套件
# 格式: "ID:NAME"用于GmSSL, "ID:NAME"用于OpenHiTLS, "NAME"用于Tongsuo
declare -a GMSSL_CIPHERS=(
    "e051:ECDHE-SM2-SM4-GCM-SM3"
    "e011:ECDHE-SM2-SM4-CBC-SM3"
    "e053:ECC-SM2-SM4-GCM-SM3"
    "e013:ECC-SM2-SM4-CBC-SM3"
)

declare -a TONGSUO_CIPHERS=(
    "ECDHE-SM2-SM4-GCM-SM3"
    "ECDHE-SM2-SM4-CBC-SM3"
    "ECC-SM2-SM4-GCM-SM3"
    "ECC-SM2-SM4-CBC-SM3"
)

declare -a OPENHITLS_CIPHERS=(
    "e051:ECDHE-SM2-SM4-GCM-SM3"
    "e011:ECDHE-SM2-SM4-CBC-SM3"
    "e053:ECC-SM2-SM4-GCM-SM3"
    "e013:ECC-SM2-SM4-CBC-SM3"
)

echo "========================================================================"
echo "  TLCP协议栈性能测试套件"
echo "========================================================================"
echo ""
echo "基础目录: $BASE_DIR"
echo "结果目录: $RESULTS_DIR"
echo "测试密码套件数量: ${#GMSSL_CIPHERS[@]}"
echo ""

# 清理旧的测试数据
echo "========================================================================"
echo "清理旧测试数据"
echo "========================================================================"
if [ -d "$RESULTS_DIR" ]; then
    echo "删除旧测试结果: $RESULTS_DIR"
    rm -rf "$RESULTS_DIR"
fi

# 删除所有旧的性能报告文件
for report in "$BASE_DIR"/PERFORMANCE_REPORT_*.md "$BASE_DIR"/COMPLETE_PERFORMANCE_REPORT.md; do
    if [ -f "$report" ]; then
        echo "删除旧测试报告: $(basename "$report")"
        rm -f "$report"
    fi
done
echo "✅ 清理完成"
echo ""

# 创建结果目录
mkdir -p "$RESULTS_DIR/gmssl"
mkdir -p "$RESULTS_DIR/tongsuo"
mkdir -p "$RESULTS_DIR/openhitls"

# 测试计数
TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

################################################################################
# 测试 GmSSL
################################################################################
echo "========================================================================"
echo "1. GmSSL 性能测试"
echo "========================================================================"
cd "$TEST_DIR/gmssl"

echo ""
echo "[1/3] 密码算法性能测试..."
if LD_LIBRARY_PATH=../../GmSSL/build/bin:$LD_LIBRARY_PATH ./test_crypto > "$RESULTS_DIR/gmssl/crypto.txt" 2>&1; then
    echo "  ✅ 密码算法测试通过"
    PASSED_TESTS=$((PASSED_TESTS + 1))
else
    echo "  ❌ 密码算法测试失败"
    FAILED_TESTS=$((FAILED_TESTS + 1))
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))

echo "[2/3] TLCP握手性能测试 (${#GMSSL_CIPHERS[@]} 个密码套件)..."
for cipher_spec in "${GMSSL_CIPHERS[@]}"; do
    IFS=':' read -r cipher_id cipher_name <<< "$cipher_spec"
    echo "  测试密码套件: $cipher_name ($cipher_id)"
    if LD_LIBRARY_PATH=../../GmSSL/build/bin:$LD_LIBRARY_PATH ./test_tlcp_handshake 100 "$cipher_id" 2>&1 | grep -v "^Connection [Ee]stablished" | grep -v "^$" > "$RESULTS_DIR/gmssl/tlcp_handshake_${cipher_id}.txt"; then
        echo "    ✅ 握手测试通过"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "    ❌ 握手测试失败"
        FAILED_TESTS=$((FAILED_TESTS + 1))
    fi
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
done

echo "[3/3] TLCP吞吐性能测试 (${#GMSSL_CIPHERS[@]} 个密码套件)..."
for cipher_spec in "${GMSSL_CIPHERS[@]}"; do
    IFS=':' read -r cipher_id cipher_name <<< "$cipher_spec"
    echo "  测试密码套件: $cipher_name ($cipher_id)"
    if LD_LIBRARY_PATH=../../GmSSL/build/bin:$LD_LIBRARY_PATH ./test_tlcp_throughput 50 "$cipher_id" > "$RESULTS_DIR/gmssl/tlcp_throughput_${cipher_id}.txt" 2>&1; then
        echo "    ✅ 吞吐测试通过"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "    ❌ 吞吐测试失败"
        FAILED_TESTS=$((FAILED_TESTS + 1))
    fi
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
done

echo ""

################################################################################
# 测试 Tongsuo
################################################################################
echo "========================================================================"
echo "2. Tongsuo 性能测试"
echo "========================================================================"
cd "$TEST_DIR/tongsuo"

echo ""
echo "[1/3] 密码算法性能测试..."
if LD_LIBRARY_PATH=../../Tongsuo:$LD_LIBRARY_PATH ./test_crypto > "$RESULTS_DIR/tongsuo/crypto.txt" 2>&1; then
    echo "  ✅ 密码算法测试通过"
    PASSED_TESTS=$((PASSED_TESTS + 1))
else
    echo "  ❌ 密码算法测试失败"
    FAILED_TESTS=$((FAILED_TESTS + 1))
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))

echo "[2/3] TLCP握手性能测试 (${#TONGSUO_CIPHERS[@]} 个密码套件)..."
for cipher_name in "${TONGSUO_CIPHERS[@]}"; do
    cipher_id=$(echo "$cipher_name" | sed 's/.*-//' | tr 'A-Z' 'a-z' | md5sum | cut -c1-4)
    echo "  测试密码套件: $cipher_name"
    if LD_LIBRARY_PATH=../../Tongsuo:$LD_LIBRARY_PATH ./test_tlcp_handshake 100 "$cipher_name" > "$RESULTS_DIR/tongsuo/tlcp_handshake_${cipher_name}.txt" 2>&1; then
        echo "    ✅ 握手测试通过"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "    ❌ 握手测试失败"
        FAILED_TESTS=$((FAILED_TESTS + 1))
    fi
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
done

echo "[3/3] TLCP吞吐性能测试 (${#TONGSUO_CIPHERS[@]} 个密码套件)..."
for cipher_name in "${TONGSUO_CIPHERS[@]}"; do
    echo "  测试密码套件: $cipher_name"
    if LD_LIBRARY_PATH=../../Tongsuo:$LD_LIBRARY_PATH ./test_tlcp_throughput 50 "$cipher_name" 2>&1 | grep -v "^\[SERVER\]" > "$RESULTS_DIR/tongsuo/tlcp_throughput_${cipher_name}.txt"; then
        echo "    ✅ 吞吐测试通过"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "    ❌ 吞吐测试失败"
        FAILED_TESTS=$((FAILED_TESTS + 1))
    fi
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
done

echo ""

################################################################################
# 测试 OpenHiTLS
################################################################################
echo "========================================================================"
echo "3. OpenHiTLS 性能测试"
echo "========================================================================"
cd "$TEST_DIR/openhitls"

echo ""
echo "[1/3] 密码算法性能测试..."
if LD_LIBRARY_PATH="../../openHiTLS/build:../../openHiTLS/platform/Secure_C/lib:$LD_LIBRARY_PATH" ./test_crypto > "$RESULTS_DIR/openhitls/crypto.txt" 2>&1; then
    echo "  ✅ 密码算法测试通过"
    PASSED_TESTS=$((PASSED_TESTS + 1))
else
    echo "  ❌ 密码算法测试失败"
    FAILED_TESTS=$((FAILED_TESTS + 1))
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))

echo "[2/3] TLCP握手性能测试 (${#OPENHITLS_CIPHERS[@]} 个密码套件)..."
for cipher_spec in "${OPENHITLS_CIPHERS[@]}"; do
    IFS=':' read -r cipher_id cipher_name <<< "$cipher_spec"
    echo "  测试密码套件: $cipher_name ($cipher_id)"
    if LD_LIBRARY_PATH="../../openHiTLS/build:../../openHiTLS/platform/Secure_C/lib:$LD_LIBRARY_PATH" ./test_tlcp_handshake 100 "$cipher_id" > "$RESULTS_DIR/openhitls/tlcp_handshake_${cipher_id}.txt" 2>&1; then
        echo "    ✅ 握手测试通过"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "    ❌ 握手测试失败"
        FAILED_TESTS=$((FAILED_TESTS + 1))
    fi
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
done

echo "[3/3] TLCP吞吐性能测试 (${#OPENHITLS_CIPHERS[@]} 个密码套件)..."
for cipher_spec in "${OPENHITLS_CIPHERS[@]}"; do
    IFS=':' read -r cipher_id cipher_name <<< "$cipher_spec"
    echo "  测试密码套件: $cipher_name ($cipher_id)"
    if LD_LIBRARY_PATH="../../openHiTLS/build:../../openHiTLS/platform/Secure_C/lib:$LD_LIBRARY_PATH" ./test_tlcp_throughput 50 "$cipher_id" > "$RESULTS_DIR/openhitls/tlcp_throughput_${cipher_id}.txt" 2>&1; then
        echo "    ✅ 吞吐测试通过"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "    ❌ 吞吐测试失败"
        FAILED_TESTS=$((FAILED_TESTS + 1))
    fi
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
done

echo ""

################################################################################
# 生成报告
################################################################################
echo "========================================================================"
echo "4. 生成性能报告"
echo "========================================================================"
cd "$TEST_DIR"

echo ""
echo "正在生成完整性能报告..."
if python3 generate_report.py; then
    # Report filename is generated dynamically, find it
    REPORT_FILE=$(ls -t "$BASE_DIR"/PERFORMANCE_REPORT_*.md 2>/dev/null | head -1)
    if [ -n "$REPORT_FILE" ]; then
        echo "  ✅ 报告生成成功: $(basename "$REPORT_FILE")"
    else
        echo "  ✅ 报告生成成功"
    fi
else
    echo "  ❌ 报告生成失败"
    exit 1
fi

################################################################################
# 测试总结
################################################################################
echo ""
echo "========================================================================"
echo "测试总结"
echo "========================================================================"
echo "总测试数: $TOTAL_TESTS"
echo "通过: $PASSED_TESTS"
echo "失败: $FAILED_TESTS"
echo ""

if [ $FAILED_TESTS -eq 0 ]; then
    echo "🎉 所有测试通过！"
    exit 0
else
    echo "⚠️  部分测试失败，请查看结果文件"
    exit 1
fi
