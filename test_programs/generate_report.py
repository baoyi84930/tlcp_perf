#!/usr/bin/env python3
"""
TLCP Protocol Stack Performance Report Generator (Enhanced Version)

This script parses test results and generates comprehensive markdown reports
with complete performance metrics and memory usage data.

Features:
- Complete metrics coverage (performance + memory for all tests)
- Extensible design for future algorithms and cipher suites
- Automated winner detection across all metrics
"""

import re
import os
import glob
import json
from datetime import datetime
from typing import Optional, Dict, List
from dataclasses import dataclass, field

@dataclass
class Metric:
    """Store performance and memory metrics for a single test"""
    name: str
    # Performance metrics
    throughput_mbps: Optional[float] = None
    ops_per_second: Optional[float] = None
    handshakes_per_sec: Optional[float] = None
    avg_latency_ms: Optional[float] = None
    # Memory metrics
    rss_mb: Optional[float] = None
    peak_rss_mb: Optional[float] = None
    # Meta
    cipher_suite: Optional[str] = None
    success: bool = False

@dataclass
class ProtocolStackResults:
    """Store all test results for a protocol stack"""
    name: str
    # Crypto algorithm results - organized by algorithm and operation
    crypto_tests: Dict[str, Metric] = field(default_factory=dict)
    # TLCP protocol results - organized by cipher suite and test type
    tlcp_tests: Dict[str, Dict[str, Metric]] = field(default_factory=dict)

    def __post_init__(self):
        # Initialize crypto test metrics
        self.crypto_tests = {
            'SM4_CBC_Encrypt': Metric('SM4 CBC Encryption'),
            'SM4_CBC_Decrypt': Metric('SM4 CBC Decryption'),
            'SM4_GCM_Encrypt': Metric('SM4 GCM Encryption'),
            'SM4_GCM_Decrypt': Metric('SM4 GCM Decryption'),
            'SM3_Hash': Metric('SM3 Hash'),
            'SM2_Sign': Metric('SM2 Sign'),
            'SM2_Verify': Metric('SM2 Verify'),
        }

def parse_crypto_results(output_file: str, results: ProtocolStackResults):
    """Parse crypto algorithm test results"""
    try:
        with open(output_file, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        print(f"Warning: {output_file} not found")
        return

    # Parse SM4 CBC Encryption
    match = re.search(r'SM4 CBC Encryption.*?Throughput:\s+([\d.]+)\s+MB/s.*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        results.crypto_tests['SM4_CBC_Encrypt'].throughput_mbps = float(match.group(1))
        results.crypto_tests['SM4_CBC_Encrypt'].peak_rss_mb = float(match.group(2))
        results.crypto_tests['SM4_CBC_Encrypt'].success = True

    # Parse SM4 CBC Decryption
    match = re.search(r'SM4 CBC Decryption.*?Throughput:\s+([\d.]+)\s+MB/s.*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        results.crypto_tests['SM4_CBC_Decrypt'].throughput_mbps = float(match.group(1))
        results.crypto_tests['SM4_CBC_Decrypt'].peak_rss_mb = float(match.group(2))
        results.crypto_tests['SM4_CBC_Decrypt'].success = True

    # Parse SM4 GCM Encryption
    match = re.search(r'SM4 GCM Encryption.*?Throughput:\s+([\d.]+)\s+MB/s.*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        results.crypto_tests['SM4_GCM_Encrypt'].throughput_mbps = float(match.group(1))
        results.crypto_tests['SM4_GCM_Encrypt'].peak_rss_mb = float(match.group(2))
        results.crypto_tests['SM4_GCM_Encrypt'].success = True

    # Parse SM4 GCM Decryption
    match = re.search(r'SM4 GCM Decryption.*?Throughput:\s+([\d.]+)\s+MB/s.*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        results.crypto_tests['SM4_GCM_Decrypt'].throughput_mbps = float(match.group(1))
        results.crypto_tests['SM4_GCM_Decrypt'].peak_rss_mb = float(match.group(2))
        results.crypto_tests['SM4_GCM_Decrypt'].success = True

    # Parse SM3 Hash
    match = re.search(r'SM3 Hash.*?Throughput:\s+([\d.]+)\s+MB/s.*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        results.crypto_tests['SM3_Hash'].throughput_mbps = float(match.group(1))
        results.crypto_tests['SM3_Hash'].peak_rss_mb = float(match.group(2))
        results.crypto_tests['SM3_Hash'].success = True

    # Parse SM2 Sign
    match = re.search(r'SM2 Sign.*?Operations/s:\s+([\d.]+).*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        results.crypto_tests['SM2_Sign'].ops_per_second = float(match.group(1))
        results.crypto_tests['SM2_Sign'].peak_rss_mb = float(match.group(2))
        results.crypto_tests['SM2_Sign'].success = True

    # Parse SM2 Verify
    match = re.search(r'SM2 Verify.*?Operations/s:\s+([\d.]+).*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        results.crypto_tests['SM2_Verify'].ops_per_second = float(match.group(1))
        results.crypto_tests['SM2_Verify'].peak_rss_mb = float(match.group(2))
        results.crypto_tests['SM2_Verify'].success = True

def normalize_cipher_suite_name(cipher_text):
    """Normalize cipher suite name by extracting name and code separately"""
    # Extract cipher suite name and code using regex
    match = re.match(r'(.+?)\s*\((0x[0-9a-fA-F]+)\)', cipher_text)
    if match:
        name = match.group(1).strip()
        code = match.group(2).strip()
        return f"{name} ({code})"
    return cipher_text.strip()

def parse_tlcp_handshake(output_file: str, results: ProtocolStackResults):
    """Parse TLCP handshake test results"""
    try:
        with open(output_file, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        return

    # Parse cipher suite
    cipher_match = re.search(r'Cipher Suite:\s+(.+)', content)
    cipher_suite_raw = cipher_match.group(1).strip() if cipher_match else 'ECDHE-SM2-SM4-GCM-SM3 (0xe051)'
    cipher_suite = normalize_cipher_suite_name(cipher_suite_raw)

    # Initialize cipher suite dict if not exists
    if cipher_suite not in results.tlcp_tests:
        results.tlcp_tests[cipher_suite] = {}

    # Parse handshake metrics
    match = re.search(r'Handshakes/sec:\s+([\d.]+).*?Avg Latency:\s+([\d.]+)\s+ms.*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        metric = Metric('TLCP Handshake', cipher_suite=cipher_suite)
        metric.handshakes_per_sec = float(match.group(1))
        metric.avg_latency_ms = float(match.group(2))
        metric.peak_rss_mb = float(match.group(3))
        metric.success = True
        results.tlcp_tests[cipher_suite]['handshake'] = metric

def parse_tlcp_throughput(output_file: str, results: ProtocolStackResults):
    """Parse TLCP throughput test results"""
    try:
        with open(output_file, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        return

    # Parse cipher suite
    cipher_match = re.search(r'Cipher Suite:\s+(.+)', content)
    cipher_suite_raw = cipher_match.group(1).strip() if cipher_match else 'ECDHE-SM2-SM4-GCM-SM3 (0xe051)'
    cipher_suite = normalize_cipher_suite_name(cipher_suite_raw)

    # Initialize cipher suite dict if not exists
    if cipher_suite not in results.tlcp_tests:
        results.tlcp_tests[cipher_suite] = {}

    # Parse throughput metrics
    match = re.search(r'Throughput:\s+([\d.]+)\s+MB/s.*?Memory \(Peak\):\s+([\d.]+)\s+MB',
                     content, re.DOTALL)
    if match:
        metric = Metric('TLCP Throughput', cipher_suite=cipher_suite)
        metric.throughput_mbps = float(match.group(1))
        metric.peak_rss_mb = float(match.group(2))
        metric.success = True
        results.tlcp_tests[cipher_suite]['throughput'] = metric

def find_winner(stacks: List[ProtocolStackResults], metric_getter, higher_is_better=True):
    """Generic function to find the winner for a specific metric"""
    values = []
    for stack in stacks:
        value = metric_getter(stack)
        if value is not None:
            values.append((stack.name, value))

    if not values:
        return None, None

    return max(values, key=lambda x: x[1]) if higher_is_better else min(values, key=lambda x: x[1])

def format_metric(value, unit='', failed_text='N/A'):
    """Format a metric value with unit, or return failed text if None"""
    if value is None:
        return failed_text
    return f"{value:.2f} {unit}".strip() if isinstance(value, float) else f"{value} {unit}".strip()

def generate_report(gmssl: ProtocolStackResults, tongsuo: ProtocolStackResults,
                   openhitls: ProtocolStackResults, output_file: str = '../COMPLETE_PERFORMANCE_REPORT.md'):
    """Generate comprehensive markdown report with all metrics"""

    lines = []

    # Header
    lines.append("# TLCP协议栈完整性能测试报告\n\n")
    lines.append("## 执行摘要\n\n")
    lines.append("本报告对三个主流TLCP协议栈（GmSSL、Tongsuo、OpenHiTLS）进行了全面的性能测试，包括：\n\n")
    lines.append("1. **密码算法性能**：SM4加密/解密、SM3哈希、SM2签名/验签\n")
    lines.append("2. **TLCP协议性能**：握手性能、数据传输吞吐量\n")
    lines.append("3. **资源占用分析**：各测试项的内存占用\n\n")
    # TLCP Configuration
    lines.append("### 🔐 TLCP测试配置\n\n")

    # Collect all cipher suites from all stacks
    all_cipher_suites = set()
    for stack in [gmssl, tongsuo, openhitls]:
        all_cipher_suites.update(stack.tlcp_tests.keys())

    if all_cipher_suites:
        for cs in sorted(all_cipher_suites):
            lines.append(f"- **算法套件**: {cs}\n")

    # Assembly Optimization Status - Load from build config
    lines.append("### ⚙️ 汇编优化状态\n\n")
    lines.append("**重要说明**：汇编优化对性能有显著影响，各协议栈的优化状态如下：\n\n")

    # Load build configuration
    build_config_file = '../build_config.json'
    build_config = None
    try:
        if os.path.exists(build_config_file):
            with open(build_config_file, 'r') as f:
                build_config = json.load(f)
    except:
        pass

    # Generate table from build config
    lines.append("| 协议栈 | SM4汇编优化 | SM3汇编优化 | SM2汇编优化 |\n")
    lines.append("|--------|------------|------------|------------|\n")

    if build_config:
        # Use actual build configuration
        platform_arch = build_config.get('platform', 'unknown')
        for stack_name in ['gmssl', 'tongsuo', 'openhitls']:
            if stack_name in build_config:
                config = build_config[stack_name]
                sm4_status = "✅" if config.get('sm4_asm', False) else "❌"
                sm3_status = "✅" if config.get('sm3_asm', False) else "❌"
                sm2_status = "✅" if config.get('sm2_asm', False) else "❌"
                stack_display = {
                    'gmssl': '**GmSSL**',
                    'tongsuo': '**Tongsuo**',
                    'openhitls': '**OpenHiTLS**'
                }
                lines.append(f"| {stack_display[stack_name]} | {sm4_status} | {sm3_status} | {sm2_status} |\n")

        # Add platform and timestamp if available
        lines.append(f"\n*平台架构: {platform_arch}*")
        if 'build_timestamp' in build_config:
            lines.append(f"  \n*构建时间: {build_config['build_timestamp']}*\n")
        else:
            lines.append("\n")
    else:
        # Fallback to default values if config file not found
        lines.append("| **GmSSL** | ❌ | ❌ | ✅ |\n")
        lines.append("| **Tongsuo** | ❌ | ❌ | ❌ |\n")
        lines.append("| **OpenHiTLS** | ✅ | ❌ | ✅ |\n")

    # ====================
    # Detailed Performance Tables
    # ====================
    lines.append("## 1. 完整性能对比表\n\n")

    # ===== 1.1 密码算法性能汇总 =====
    lines.append("### 1.1 密码算法性能对比\n\n")
    lines.append("#### 1.1.1 SM4性能对比\n\n")
    lines.append("| 测试项目 | 指标 | GmSSL | Tongsuo | OpenHiTLS | 🥇 冠军 |\n")
    lines.append("|---------|------|-------|---------|-----------|----------|\n")

    # SM4 CBC Encryption - Performance
    sm4_enc_g = format_metric(gmssl.crypto_tests['SM4_CBC_Encrypt'].throughput_mbps, 'MB/s')
    sm4_enc_t = format_metric(tongsuo.crypto_tests['SM4_CBC_Encrypt'].throughput_mbps, 'MB/s')
    sm4_enc_o = format_metric(openhitls.crypto_tests['SM4_CBC_Encrypt'].throughput_mbps, 'MB/s')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_CBC_Encrypt'].throughput_mbps)
    lines.append(f"| **SM4 CBC 加密** | 吞吐量 | {sm4_enc_g} | {sm4_enc_t} | {sm4_enc_o} | {winner_name or 'N/A'} |\n")

    # SM4 CBC Encryption - Memory
    sm4_enc_mem_g = format_metric(gmssl.crypto_tests['SM4_CBC_Encrypt'].peak_rss_mb, 'MB')
    sm4_enc_mem_t = format_metric(tongsuo.crypto_tests['SM4_CBC_Encrypt'].peak_rss_mb, 'MB')
    sm4_enc_mem_o = format_metric(openhitls.crypto_tests['SM4_CBC_Encrypt'].peak_rss_mb, 'MB')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_CBC_Encrypt'].peak_rss_mb,
                                  higher_is_better=False)
    lines.append(f"| | 内存占用 | {sm4_enc_mem_g} | {sm4_enc_mem_t} | {sm4_enc_mem_o} | {winner_name or 'N/A'} |\n")

    # SM4 CBC Decryption - Performance
    sm4_dec_g = format_metric(gmssl.crypto_tests['SM4_CBC_Decrypt'].throughput_mbps, 'MB/s')
    sm4_dec_t = format_metric(tongsuo.crypto_tests['SM4_CBC_Decrypt'].throughput_mbps, 'MB/s')
    sm4_dec_o = format_metric(openhitls.crypto_tests['SM4_CBC_Decrypt'].throughput_mbps, 'MB/s')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_CBC_Decrypt'].throughput_mbps)
    lines.append(f"| **SM4 CBC 解密** | 吞吐量 | {sm4_dec_g} | {sm4_dec_t} | {sm4_dec_o} | {winner_name or 'N/A'} |\n")

    # SM4 CBC Decryption - Memory
    sm4_dec_mem_g = format_metric(gmssl.crypto_tests['SM4_CBC_Decrypt'].peak_rss_mb, 'MB')
    sm4_dec_mem_t = format_metric(tongsuo.crypto_tests['SM4_CBC_Decrypt'].peak_rss_mb, 'MB')
    sm4_dec_mem_o = format_metric(openhitls.crypto_tests['SM4_CBC_Decrypt'].peak_rss_mb, 'MB')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_CBC_Decrypt'].peak_rss_mb,
                                  higher_is_better=False)
    lines.append(f"| | 内存占用 | {sm4_dec_mem_g} | {sm4_dec_mem_t} | {sm4_dec_mem_o} | {winner_name or 'N/A'} |\n")

    # ===== SM4 GCM =====
    lines.append("\n#### 1.1.2 SM4 GCM性能对比\n\n")
    lines.append("| 测试项目 | 指标 | GmSSL | Tongsuo | OpenHiTLS | 🥇 冠军 |\n")
    lines.append("|---------|------|-------|---------|-----------|----------|\n")

    # SM4 GCM Encryption - Performance
    sm4_gcm_enc_g = format_metric(gmssl.crypto_tests['SM4_GCM_Encrypt'].throughput_mbps, 'MB/s')
    sm4_gcm_enc_t = format_metric(tongsuo.crypto_tests['SM4_GCM_Encrypt'].throughput_mbps, 'MB/s')
    sm4_gcm_enc_o = format_metric(openhitls.crypto_tests['SM4_GCM_Encrypt'].throughput_mbps, 'MB/s')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_GCM_Encrypt'].throughput_mbps)
    lines.append(f"| **SM4 GCM 加密** | 吞吐量 | {sm4_gcm_enc_g} | {sm4_gcm_enc_t} | {sm4_gcm_enc_o} | {winner_name or 'N/A'} |\n")

    # SM4 GCM Encryption - Memory
    sm4_gcm_enc_mem_g = format_metric(gmssl.crypto_tests['SM4_GCM_Encrypt'].peak_rss_mb, 'MB')
    sm4_gcm_enc_mem_t = format_metric(tongsuo.crypto_tests['SM4_GCM_Encrypt'].peak_rss_mb, 'MB')
    sm4_gcm_enc_mem_o = format_metric(openhitls.crypto_tests['SM4_GCM_Encrypt'].peak_rss_mb, 'MB')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_GCM_Encrypt'].peak_rss_mb,
                                  higher_is_better=False)
    lines.append(f"| | 内存占用 | {sm4_gcm_enc_mem_g} | {sm4_gcm_enc_mem_t} | {sm4_gcm_enc_mem_o} | {winner_name or 'N/A'} |\n")

    # SM4 GCM Decryption - Performance
    sm4_gcm_dec_g = format_metric(gmssl.crypto_tests['SM4_GCM_Decrypt'].throughput_mbps, 'MB/s')
    sm4_gcm_dec_t = format_metric(tongsuo.crypto_tests['SM4_GCM_Decrypt'].throughput_mbps, 'MB/s')
    sm4_gcm_dec_o = format_metric(openhitls.crypto_tests['SM4_GCM_Decrypt'].throughput_mbps, 'MB/s')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_GCM_Decrypt'].throughput_mbps)
    lines.append(f"| **SM4 GCM 解密** | 吞吐量 | {sm4_gcm_dec_g} | {sm4_gcm_dec_t} | {sm4_gcm_dec_o} | {winner_name or 'N/A'} |\n")

    # SM4 GCM Decryption - Memory
    sm4_gcm_dec_mem_g = format_metric(gmssl.crypto_tests['SM4_GCM_Decrypt'].peak_rss_mb, 'MB')
    sm4_gcm_dec_mem_t = format_metric(tongsuo.crypto_tests['SM4_GCM_Decrypt'].peak_rss_mb, 'MB')
    sm4_gcm_dec_mem_o = format_metric(openhitls.crypto_tests['SM4_GCM_Decrypt'].peak_rss_mb, 'MB')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM4_GCM_Decrypt'].peak_rss_mb,
                                  higher_is_better=False)
    lines.append(f"| | 内存占用 | {sm4_gcm_dec_mem_g} | {sm4_gcm_dec_mem_t} | {sm4_gcm_dec_mem_o} | {winner_name or 'N/A'} |\n")

    # ===== SM3 Hash =====
    lines.append("\n#### 1.1.3 SM3哈希性能对比\n\n")
    lines.append("| 测试项目 | 指标 | GmSSL | Tongsuo | OpenHiTLS | 🥇 冠军 |\n")
    lines.append("|---------|------|-------|---------|-----------|----------|\n")

    # SM3 - Performance
    sm3_g = format_metric(gmssl.crypto_tests['SM3_Hash'].throughput_mbps, 'MB/s')
    sm3_t = format_metric(tongsuo.crypto_tests['SM3_Hash'].throughput_mbps, 'MB/s')
    sm3_o = format_metric(openhitls.crypto_tests['SM3_Hash'].throughput_mbps, 'MB/s')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM3_Hash'].throughput_mbps)
    lines.append(f"| **SM3 哈希** | 吞吐量 | {sm3_g} | {sm3_t} | {sm3_o} | {winner_name or 'N/A'} |\n")

    # SM3 - Memory
    sm3_mem_g = format_metric(gmssl.crypto_tests['SM3_Hash'].peak_rss_mb, 'MB')
    sm3_mem_t = format_metric(tongsuo.crypto_tests['SM3_Hash'].peak_rss_mb, 'MB')
    sm3_mem_o = format_metric(openhitls.crypto_tests['SM3_Hash'].peak_rss_mb, 'MB')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM3_Hash'].peak_rss_mb,
                                  higher_is_better=False)
    lines.append(f"| | 内存占用 | {sm3_mem_g} | {sm3_mem_t} | {sm3_mem_o} | {winner_name or 'N/A'} |\n")

    # ===== SM2 =====
    lines.append("\n#### 1.1.4 SM2性能对比\n\n")
    lines.append("| 测试项目 | 指标 | GmSSL | Tongsuo | OpenHiTLS | 🥇 冠军 |\n")
    lines.append("|---------|------|-------|---------|-----------|----------|\n")

    # SM2 Sign - Performance
    sm2s_g = format_metric(gmssl.crypto_tests['SM2_Sign'].ops_per_second, 'ops/s')
    sm2s_t = format_metric(tongsuo.crypto_tests['SM2_Sign'].ops_per_second, 'ops/s')
    sm2s_o = format_metric(openhitls.crypto_tests['SM2_Sign'].ops_per_second, 'ops/s')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM2_Sign'].ops_per_second)
    lines.append(f"| **SM2 签名** | 性能 | {sm2s_g} | {sm2s_t} | {sm2s_o} | {winner_name or 'N/A'} |\n")

    # SM2 Sign - Memory
    sm2s_mem_g = format_metric(gmssl.crypto_tests['SM2_Sign'].peak_rss_mb, 'MB')
    sm2s_mem_t = format_metric(tongsuo.crypto_tests['SM2_Sign'].peak_rss_mb, 'MB')
    sm2s_mem_o = format_metric(openhitls.crypto_tests['SM2_Sign'].peak_rss_mb, 'MB')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM2_Sign'].peak_rss_mb,
                                  higher_is_better=False)
    lines.append(f"| | 内存占用 | {sm2s_mem_g} | {sm2s_mem_t} | {sm2s_mem_o} | {winner_name or 'N/A'} |\n")

    # SM2 Verify - Performance
    sm2v_g = format_metric(gmssl.crypto_tests['SM2_Verify'].ops_per_second, 'ops/s')
    sm2v_t = format_metric(tongsuo.crypto_tests['SM2_Verify'].ops_per_second, 'ops/s')
    sm2v_o = format_metric(openhitls.crypto_tests['SM2_Verify'].ops_per_second, 'ops/s')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM2_Verify'].ops_per_second)
    lines.append(f"| **SM2 验签** | 性能 | {sm2v_g} | {sm2v_t} | {sm2v_o} | {winner_name or 'N/A'} |\n")

    # SM2 Verify - Memory
    sm2v_mem_g = format_metric(gmssl.crypto_tests['SM2_Verify'].peak_rss_mb, 'MB')
    sm2v_mem_t = format_metric(tongsuo.crypto_tests['SM2_Verify'].peak_rss_mb, 'MB')
    sm2v_mem_o = format_metric(openhitls.crypto_tests['SM2_Verify'].peak_rss_mb, 'MB')
    winner_name, _ = find_winner([gmssl, tongsuo, openhitls],
                                  lambda s: s.crypto_tests['SM2_Verify'].peak_rss_mb,
                                  higher_is_better=False)
    lines.append(f"| | 内存占用 | {sm2v_mem_g} | {sm2v_mem_t} | {sm2v_mem_o} | {winner_name or 'N/A'} |\n")

    # ===== 1.2 TLCP协议性能汇总 =====
    lines.append("\n### 1.2 TLCP协议性能对比\n\n")

    # Process each cipher suite
    for cipher_suite in sorted(all_cipher_suites):
        lines.append(f"#### 密码套件: {cipher_suite}\n\n")
        lines.append("| 测试项目 | 指标 | GmSSL | Tongsuo | OpenHiTLS | 🥇 冠军 |\n")
        lines.append("|---------|------|-------|---------|-----------|----------|\n")

        # Handshake - Performance (Handshakes/sec)
        def get_hs_perf(stack):
            return stack.tlcp_tests.get(cipher_suite, {}).get('handshake', Metric('')).handshakes_per_sec

        hs_g = format_metric(get_hs_perf(gmssl), 'hs/s', '⏳ 未测试')
        hs_t = format_metric(get_hs_perf(tongsuo), 'hs/s', '⏳ 未测试')
        hs_o = format_metric(get_hs_perf(openhitls), 'hs/s', '⏳ 未测试')
        winner_name, _ = find_winner([gmssl, tongsuo, openhitls], get_hs_perf)
        lines.append(f"| **TLCP 握手** | 性能 | {hs_g} | {hs_t} | {hs_o} | {winner_name or 'N/A'} |\n")

        # Handshake - Latency
        def get_hs_latency(stack):
            return stack.tlcp_tests.get(cipher_suite, {}).get('handshake', Metric('')).avg_latency_ms

        hsl_g = format_metric(get_hs_latency(gmssl), 'ms', '⏳ 未测试')
        hsl_t = format_metric(get_hs_latency(tongsuo), 'ms', '⏳ 未测试')
        hsl_o = format_metric(get_hs_latency(openhitls), 'ms', '⏳ 未测试')
        winner_name, _ = find_winner([gmssl, tongsuo, openhitls], get_hs_latency, higher_is_better=False)
        lines.append(f"| | 延迟 | {hsl_g} | {hsl_t} | {hsl_o} | {winner_name or 'N/A'} |\n")

        # Handshake - Memory
        def get_hs_mem(stack):
            return stack.tlcp_tests.get(cipher_suite, {}).get('handshake', Metric('')).peak_rss_mb

        hsm_g = format_metric(get_hs_mem(gmssl), 'MB', '⏳ 未测试')
        hsm_t = format_metric(get_hs_mem(tongsuo), 'MB', '⏳ 未测试')
        hsm_o = format_metric(get_hs_mem(openhitls), 'MB', '⏳ 未测试')
        winner_name, _ = find_winner([gmssl, tongsuo, openhitls], get_hs_mem, higher_is_better=False)
        lines.append(f"| | 内存占用 | {hsm_g} | {hsm_t} | {hsm_o} | {winner_name or 'N/A'} |\n")

        # Throughput - Performance
        def get_tp_perf(stack):
            return stack.tlcp_tests.get(cipher_suite, {}).get('throughput', Metric('')).throughput_mbps

        tp_g = format_metric(get_tp_perf(gmssl), 'MB/s', '⏳ 未测试')
        tp_t = format_metric(get_tp_perf(tongsuo), 'MB/s', '⏳ 未测试')
        tp_o = format_metric(get_tp_perf(openhitls), 'MB/s', '⏳ 未测试')
        winner_name, _ = find_winner([gmssl, tongsuo, openhitls], get_tp_perf)
        lines.append(f"| **TLCP 吞吐** | 性能 | {tp_g} | {tp_t} | {tp_o} | {winner_name or 'N/A'} |\n")

        # Throughput - Memory
        def get_tp_mem(stack):
            return stack.tlcp_tests.get(cipher_suite, {}).get('throughput', Metric('')).peak_rss_mb

        tpm_g = format_metric(get_tp_mem(gmssl), 'MB', '⏳ 未测试')
        tpm_t = format_metric(get_tp_mem(tongsuo), 'MB', '⏳ 未测试')
        tpm_o = format_metric(get_tp_mem(openhitls), 'MB', '⏳ 未测试')
        winner_name, _ = find_winner([gmssl, tongsuo, openhitls], get_tp_mem, higher_is_better=False)
        lines.append(f"| | 内存占用 | {tpm_g} | {tpm_t} | {tpm_o} | {winner_name or 'N/A'} |\n")

        lines.append("\n")

    # Footer
    lines.append("\n---\n\n")
    lines.append(f"**报告生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    lines.append("**测试执行**: 自动化脚本 (run_all_tests.sh)\n")

    # Write report
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(''.join(lines))

    print(f"\n✅ Report generated: {output_file}")

def load_build_config(base_dir: str) -> Dict:
    """Load build configuration to determine platform and assembly status"""
    config_file = os.path.join(base_dir, 'build_config.json')
    if os.path.exists(config_file):
        try:
            with open(config_file, 'r') as f:
                return json.load(f)
        except:
            pass
    return {}

def generate_report_filename(build_config: Dict) -> str:
    """Generate report filename based on platform and assembly optimization status

    Format: PERFORMANCE_REPORT_{platform}_{asm_status}.md
    Examples:
        - PERFORMANCE_REPORT_x86_64_asm.md
        - PERFORMANCE_REPORT_x86_64_noasm.md
        - PERFORMANCE_REPORT_aarch64_asm.md
    """
    platform = build_config.get('platform', 'unknown')

    # Determine assembly status by checking if any stack has assembly enabled
    has_asm = False
    for stack in ['gmssl', 'tongsuo', 'openhitls']:
        if stack in build_config:
            stack_config = build_config[stack]
            if any([stack_config.get('sm4_asm'), stack_config.get('sm3_asm'), stack_config.get('sm2_asm')]):
                has_asm = True
                break

    asm_status = 'asm' if has_asm else 'noasm'

    return f'PERFORMANCE_REPORT_{platform}_{asm_status}.md'

def main():
    """Main execution"""
    print("=" * 70)
    print("TLCP Protocol Stack Performance Report Generator")
    print("=" * 70)
    print()

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    results_dir = os.path.join(base_dir, 'results')

    # Load build configuration
    build_config = load_build_config(base_dir)
    platform = build_config.get('platform', 'unknown')
    print(f"Detected platform: {platform}")
    if build_config:
        print(f"Build configuration loaded from build_config.json")

    # Parse GmSSL results
    print("Parsing GmSSL results...")
    gmssl = ProtocolStackResults('GmSSL')
    parse_crypto_results(os.path.join(results_dir, 'gmssl/crypto.txt'), gmssl)
    # Parse all TLCP handshake results (including cipher-specific files)
    for hs_file in glob.glob(os.path.join(results_dir, 'gmssl/tlcp_handshake*.txt')):
        parse_tlcp_handshake(hs_file, gmssl)
    # Parse all TLCP throughput results (including cipher-specific files)
    for tp_file in glob.glob(os.path.join(results_dir, 'gmssl/tlcp_throughput*.txt')):
        parse_tlcp_throughput(tp_file, gmssl)

    # Parse Tongsuo results
    print("Parsing Tongsuo results...")
    tongsuo = ProtocolStackResults('Tongsuo')
    parse_crypto_results(os.path.join(results_dir, 'tongsuo/crypto.txt'), tongsuo)
    # Parse all TLCP handshake results (including cipher-specific files)
    for hs_file in glob.glob(os.path.join(results_dir, 'tongsuo/tlcp_handshake*.txt')):
        parse_tlcp_handshake(hs_file, tongsuo)
    # Parse all TLCP throughput results (including cipher-specific files)
    for tp_file in glob.glob(os.path.join(results_dir, 'tongsuo/tlcp_throughput*.txt')):
        parse_tlcp_throughput(tp_file, tongsuo)

    # Parse OpenHiTLS results
    print("Parsing OpenHiTLS results...")
    openhitls = ProtocolStackResults('OpenHiTLS')
    parse_crypto_results(os.path.join(results_dir, 'openhitls/crypto.txt'), openhitls)
    # Parse all TLCP handshake results (including cipher-specific files)
    for hs_file in glob.glob(os.path.join(results_dir, 'openhitls/tlcp_handshake*.txt')):
        parse_tlcp_handshake(hs_file, openhitls)
    # Parse all TLCP throughput results (including cipher-specific files)
    for tp_file in glob.glob(os.path.join(results_dir, 'openhitls/tlcp_throughput*.txt')):
        parse_tlcp_throughput(tp_file, openhitls)

    # Generate report with dynamic filename
    print("\nGenerating report...")
    report_filename = generate_report_filename(build_config)
    report_file = os.path.join(base_dir, report_filename)
    print(f"Report file: {report_filename}")
    generate_report(gmssl, tongsuo, openhitls, report_file)

    print("\n" + "=" * 70)
    print("Report generation completed!")
    print("=" * 70)

if __name__ == '__main__':
    main()
