#!/bin/bash

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Get project root directory (parent of certs/)
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Set GmSSL path relative to project root
export GMSSL="$PROJECT_ROOT/GmSSL/build/bin/gmssl"
export LD_LIBRARY_PATH="$PROJECT_ROOT/GmSSL/build/bin:$LD_LIBRARY_PATH"

echo "Generating TLCP certificates..."

# 1. Generate CA certificate and key
echo "1. Generating CA certificate..."
$GMSSL sm2keygen -pass 1234 -out ca.key
$GMSSL certgen -C CN -ST Beijing -L Beijing -O "Test CA" -OU "Test" \
    -CN "Test Root CA" -days 3650 -key ca.key -pass 1234 \
    -key_usage keyCertSign -key_usage cRLSign \
    -out ca.crt

# 2. Generate server signing certificate
echo "2. Generating server signing certificate..."
$GMSSL sm2keygen -pass 1234 -out server_sign.key
$GMSSL reqgen -C CN -ST Beijing -L Beijing -O "Test Server" -OU "Test" \
    -CN "localhost" -key server_sign.key -pass 1234 -out server_sign.req
$GMSSL reqsign -in server_sign.req -days 365 \
    -key_usage digitalSignature -key_usage nonRepudiation \
    -cacert ca.crt -key ca.key -pass 1234 -out server_sign.crt

# 3. Generate server encryption certificate
echo "3. Generating server encryption certificate..."
$GMSSL sm2keygen -pass 1234 -out server_enc.key
$GMSSL reqgen -C CN -ST Beijing -L Beijing -O "Test Server" -OU "Test" \
    -CN "localhost" -key server_enc.key -pass 1234 -out server_enc.req
$GMSSL reqsign -in server_enc.req -days 365 \
    -key_usage keyEncipherment -key_usage dataEncipherment \
    -cacert ca.crt -key ca.key -pass 1234 -out server_enc.crt

# 4. Generate client signing certificate (for mutual auth)
echo "4. Generating client signing certificate..."
$GMSSL sm2keygen -pass 1234 -out client_sign.key
$GMSSL reqgen -C CN -ST Beijing -L Beijing -O "Test Client" -OU "Test" \
    -CN "Test Client" -key client_sign.key -pass 1234 -out client_sign.req
$GMSSL reqsign -in client_sign.req -days 365 \
    -key_usage digitalSignature \
    -cacert ca.crt -key ca.key -pass 1234 -out client_sign.crt

# 5. Generate client encryption certificate
echo "5. Generating client encryption certificate..."
$GMSSL sm2keygen -pass 1234 -out client_enc.key
$GMSSL reqgen -C CN -ST Beijing -L Beijing -O "Test Client" -OU "Test" \
    -CN "Test Client" -key client_enc.key -pass 1234 -out client_enc.req
$GMSSL reqsign -in client_enc.req -days 365 \
    -key_usage keyEncipherment \
    -cacert ca.crt -key ca.key -pass 1234 -out client_enc.crt

# 6. Generate certificate chain files (for GmSSL)
echo "6. Generating certificate chain files..."
cat server_sign.crt server_enc.crt > server_chain.crt
cat client_sign.crt client_enc.crt > client_chain.crt

# Cleanup CSR files
rm -f *.req

echo ""
echo "Certificate generation completed!"
echo ""
echo "Generated certificates:"
echo "  CA: ca.crt, ca.key"
echo "  Server: server_sign.crt/.key, server_enc.crt/.key, server_chain.crt"
echo "  Client: client_sign.crt/.key, client_enc.crt/.key, client_chain.crt"
echo ""
ls -lh *.crt *.key
