#!/bin/bash

echo "========================================"
echo "Running All OpenHiTLS Tests"
echo "========================================"
echo ""

export LD_LIBRARY_PATH=../../openHiTLS/build:../../openHiTLS/platform/Secure_C/lib:$LD_LIBRARY_PATH

# Create results directory
mkdir -p ../../results/openhitls

# Test 1: Crypto algorithms
echo "Test 1: Crypto Algorithm Performance"
echo "----------------------------------------"
./test_crypto > ../../results/openhitls/crypto.txt 2>&1
if [ $? -eq 0 ]; then
    echo "✅ PASSED"
    tail -20 ../../results/openhitls/crypto.txt
else
    echo "❌ FAILED"
    tail -50 ../../results/openhitls/crypto.txt
fi
echo ""

# Test 2: TLCP Handshake (100 for quick test)
echo "Test 2: TLCP Handshake Performance"
echo "----------------------------------------"
./test_tlcp_handshake 100 2>&1 | grep -v "^\[SERVER\]" > ../../results/openhitls/tlcp_handshake.txt
if [ $? -eq 0 ]; then
    echo "✅ PASSED"
    grep -A 12 "TLCP Handshake Performance" ../../results/openhitls/tlcp_handshake.txt | tail -13
else
    echo "❌ FAILED"
    tail -50 ../../results/openhitls/tlcp_handshake.txt
fi
echo ""

# Test 3: TLCP Throughput (50MB for quick test)
echo "Test 3: TLCP Throughput Performance"
echo "----------------------------------------"
./test_tlcp_throughput 50 2>&1 | grep -v "^\[SERVER\]" > ../../results/openhitls/tlcp_throughput.txt
if [ $? -eq 0 ]; then
    echo "✅ PASSED"
    grep -A 12 "TLCP Throughput Performance" ../../results/openhitls/tlcp_throughput.txt | tail -13
else
    echo "❌ FAILED"
    tail -50 ../../results/openhitls/tlcp_throughput.txt
fi
echo ""

echo "========================================"
echo "All Tests Completed"
echo "========================================"
