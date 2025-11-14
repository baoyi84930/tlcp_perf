#!/bin/bash

echo "========================================"
echo "Running All Tongsuo Tests"
echo "========================================"
echo ""

# Test 1: Crypto algorithms
echo "Test 1: Crypto Algorithm Performance"
echo "----------------------------------------"
./test_crypto > /tmp/tongsuo_crypto.txt 2>&1
if [ $? -eq 0 ]; then
    echo "✅ PASSED"
    tail -20 /tmp/tongsuo_crypto.txt
else
    echo "❌ FAILED"
    tail -50 /tmp/tongsuo_crypto.txt
fi
echo ""

# Test 2: TLCP Handshake (100 for quick test)
echo "Test 2: TLCP Handshake Performance"
echo "----------------------------------------"
./test_tlcp_handshake 100 > /tmp/tongsuo_handshake.txt 2>&1
if [ $? -eq 0 ]; then
    echo "✅ PASSED"
    grep -A 10 "TLCP Handshake Performance" /tmp/tongsuo_handshake.txt | tail -11
else
    echo "❌ FAILED"
    tail -50 /tmp/tongsuo_handshake.txt
fi
echo ""

# Test 3: TLCP Throughput (50MB for quick test)
echo "Test 3: TLCP Throughput Performance"
echo "----------------------------------------"
./test_tlcp_throughput 50 > /tmp/tongsuo_throughput.txt 2>&1
if [ $? -eq 0 ]; then
    echo "✅ PASSED"
    grep -A 10 "TLCP Throughput Performance" /tmp/tongsuo_throughput.txt | tail -11
else
    echo "❌ FAILED"
    tail -50 /tmp/tongsuo_throughput.txt
fi
echo ""

echo "========================================"
echo "All Tests Completed"
echo "========================================"
