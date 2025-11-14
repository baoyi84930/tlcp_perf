/*
 * OpenHiTLS TLCP Throughput Performance Test
 * Tests TLCP data transfer throughput using OpenHiTLS library
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <signal.h>
#include "securec.h"
#include "bsl_sal.h"
#include "bsl_uio.h"
#include "crypt_eal_init.h"
#include "crypt_errno.h"
#include "hitls.h"
#include "hitls_config.h"
#include "hitls_cert.h"
#include "hitls_cert_init.h"
#include "hitls_crypt_init.h"
#include "hitls_pki_cert.h"
#include "../common/test_utils.h"

#define SERVER_PORT 8448
#define TEST_DATA_SIZE (100 * 1024 * 1024)  // 100 MB
#define BUFFER_SIZE (64 * 1024)              // 64 KB buffer

// Cipher suite definitions
typedef struct {
    uint16_t id;
    const char *name;
    const char *code;
} CipherSuite;

static const CipherSuite CIPHER_SUITES[] = {
    {0xe051, "ECDHE-SM2-SM4-GCM-SM3", "0xe051"},
    {0xe011, "ECDHE-SM2-SM4-CBC-SM3", "0xe011"},
    {0xe053, "ECC-SM2-SM4-GCM-SM3", "0xe053"},
    {0xe013, "ECC-SM2-SM4-CBC-SM3", "0xe013"},
};

static const CipherSuite* get_cipher_suite(uint16_t cipher_id) {
    for (size_t i = 0; i < sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]); i++) {
        if (CIPHER_SUITES[i].id == cipher_id) {
            return &CIPHER_SUITES[i];
        }
    }
    return NULL;
}

#define HITLS_CERTS_PATH "../../openHiTLS/testcode/testdata/tls/certificate/der/sm2_with_userid/"
#define CA_CERT_FILE HITLS_CERTS_PATH "ca.crt"
#define CA_INTER_FILE HITLS_CERTS_PATH "inter.crt"
#define SERVER_SIGN_CERT_FILE HITLS_CERTS_PATH "sign.crt"
#define SERVER_SIGN_KEY_FILE HITLS_CERTS_PATH "sign.key"
#define SERVER_ENC_CERT_FILE HITLS_CERTS_PATH "enc.crt"
#define SERVER_ENC_KEY_FILE HITLS_CERTS_PATH "enc.key"

static int32_t HiTLSInit() {
    int32_t ret = CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL);
    if (ret != CRYPT_SUCCESS) {
        fprintf(stderr, "CRYPT_EAL_Init failed: 0x%x\n", ret);
        return -1;
    }
    HITLS_CertMethodInit();
    HITLS_CryptMethodInit();
    return 0;
}

// Server process function
int run_server(size_t expected_bytes, uint16_t cipher_id) {
    int server_sock, client_sock;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    HITLS_X509_Cert *rootCA = NULL, *subCA = NULL;
    unsigned char buffer[BUFFER_SIZE];
    size_t total_received = 0;
    uint32_t bytes_read;
    int ret;

    if (HiTLSInit() != 0) {
        return -1;
    }

    config = HITLS_CFG_NewTLCPConfig();
    if (config == NULL) {
        fprintf(stderr, "[SERVER] Failed to create TLCP config\n");
        return -1;
    }

    // Set cipher suite
    uint16_t ciphers[] = {cipher_id};
    ret = HITLS_CFG_SetCipherSuites(config, ciphers, 1);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to set cipher suite: 0x%x\n", ret);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    HITLS_CFG_SetClientVerifySupport(config, false);
    HITLS_CFG_SetCheckKeyUsage(config, false);

    // Load CA certificates
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CA_CERT_FILE, &rootCA);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to parse CA cert: %d\n", ret);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CA_INTER_FILE, &subCA);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to parse intermediate cert: %d\n", ret);
        HITLS_X509_CertFree(rootCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    HITLS_CFG_AddCertToStore(config, rootCA, TLS_CERT_STORE_TYPE_DEFAULT, true);
    HITLS_CFG_AddCertToStore(config, subCA, TLS_CERT_STORE_TYPE_DEFAULT, true);

    // Load server certificates and keys
    HITLS_CERT_X509 *signCert = HITLS_CFG_ParseCert(config,
        (const uint8_t *)SERVER_SIGN_CERT_FILE,
        strlen(SERVER_SIGN_CERT_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!signCert) goto cleanup;
    ret = HITLS_CFG_SetTlcpCertificate(config, signCert, true, false);
    HITLS_CFG_FreeCert(config, signCert);
    if (ret != HITLS_SUCCESS) goto cleanup;

    HITLS_CERT_Key *signKey = HITLS_CFG_ParseKey(config,
        (const uint8_t *)SERVER_SIGN_KEY_FILE,
        strlen(SERVER_SIGN_KEY_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!signKey) goto cleanup;
    ret = HITLS_CFG_SetTlcpPrivateKey(config, signKey, true, false);
    HITLS_CFG_FreeKey(config, signKey);
    if (ret != HITLS_SUCCESS) goto cleanup;

    HITLS_CERT_X509 *encCert = HITLS_CFG_ParseCert(config,
        (const uint8_t *)SERVER_ENC_CERT_FILE,
        strlen(SERVER_ENC_CERT_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!encCert) goto cleanup;
    ret = HITLS_CFG_SetTlcpCertificate(config, encCert, true, true);
    HITLS_CFG_FreeCert(config, encCert);
    if (ret != HITLS_SUCCESS) goto cleanup;

    HITLS_CERT_Key *encKey = HITLS_CFG_ParseKey(config,
        (const uint8_t *)SERVER_ENC_KEY_FILE,
        strlen(SERVER_ENC_KEY_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!encKey) goto cleanup;
    ret = HITLS_CFG_SetTlcpPrivateKey(config, encKey, true, true);
    HITLS_CFG_FreeKey(config, encKey);
    if (ret != HITLS_SUCCESS) goto cleanup;

    // Create and bind server socket
    server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock < 0) {
        fprintf(stderr, "[SERVER] Failed to create socket\n");
        goto cleanup;
    }

    int opt = 1;
    setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(SERVER_PORT);

    if (bind(server_sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        fprintf(stderr, "[SERVER] Bind failed\n");
        close(server_sock);
        goto cleanup;
    }

    listen(server_sock, 1);
    printf("[SERVER] Listening on port %d\n", SERVER_PORT);

    // Accept connection
    client_sock = accept(server_sock, (struct sockaddr*)&client_addr, &client_len);
    if (client_sock < 0) {
        fprintf(stderr, "[SERVER] Accept failed\n");
        close(server_sock);
        goto cleanup;
    }

    printf("[SERVER] Client connected\n");

    // Create HITLS context
    ctx = HITLS_New(config);
    if (!ctx) {
        fprintf(stderr, "[SERVER] Failed to create HITLS context\n");
        close(client_sock);
        close(server_sock);
        goto cleanup;
    }

    // Create UIO
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (!uio) {
        fprintf(stderr, "[SERVER] Failed to create UIO\n");
        HITLS_Free(ctx);
        close(client_sock);
        close(server_sock);
        goto cleanup;
    }

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(client_sock), &client_sock);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to set UIO fd\n");
        BSL_UIO_Free(uio);
        HITLS_Free(ctx);
        close(client_sock);
        close(server_sock);
        goto cleanup;
    }

    ret = HITLS_SetUio(ctx, uio);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to set UIO\n");
        BSL_UIO_Free(uio);
        HITLS_Free(ctx);
        close(client_sock);
        close(server_sock);
        goto cleanup;
    }

    // Perform handshake
    ret = HITLS_Accept(ctx);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Handshake failed: 0x%x\n", ret);
        HITLS_Close(ctx);
        HITLS_Free(ctx);
        close(client_sock);
        close(server_sock);
        goto cleanup;
    }

    printf("[SERVER] Handshake completed, receiving data...\n");

    // Receive data
    while (total_received < expected_bytes) {
        ret = HITLS_Read(ctx, buffer, BUFFER_SIZE, &bytes_read);
        if (ret != HITLS_SUCCESS || bytes_read == 0) {
            break;
        }

        total_received += bytes_read;

        if (total_received % (10 * 1024 * 1024) == 0 || total_received >= expected_bytes) {
            printf("[SERVER] Received: %.2f MB / %.2f MB\n",
                   total_received / (1024.0 * 1024.0),
                   expected_bytes / (1024.0 * 1024.0));
        }
    }

    printf("[SERVER] Total received: %.2f MB\n", total_received / (1024.0 * 1024.0));

    // Send acknowledgment
    const char *ack = "OK";
    uint32_t ack_sent;
    HITLS_Write(ctx, (const uint8_t*)ack, strlen(ack), &ack_sent);

    HITLS_Close(ctx);
    HITLS_Free(ctx);
    close(client_sock);
    close(server_sock);

cleanup:
    if (rootCA) HITLS_X509_CertFree(rootCA);
    if (subCA) HITLS_X509_CertFree(subCA);
    if (config) HITLS_CFG_FreeConfig(config);
    CRYPT_EAL_Cleanup(0);

    return 0;
}

// Client process function
int run_client(size_t data_size, uint16_t cipher_id) {
    struct sockaddr_in server_addr;
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    HITLS_X509_Cert *rootCA = NULL, *subCA = NULL;
    unsigned char *buffer = NULL;
    size_t total_sent = 0;
    uint32_t bytes_sent;
    test_timer_t timer;
    int sock;
    int ret;

    sleep(1);  // Give server time to start

    buffer = (unsigned char*)malloc(BUFFER_SIZE);
    if (!buffer) {
        fprintf(stderr, "[CLIENT] Failed to allocate buffer\n");
        return -1;
    }

    test_generate_pattern_data(buffer, BUFFER_SIZE, 0xAA);

    if (HiTLSInit() != 0) {
        free(buffer);
        return -1;
    }

    config = HITLS_CFG_NewTLCPConfig();
    if (!config) {
        fprintf(stderr, "[CLIENT] Failed to create TLCP config\n");
        free(buffer);
        return -1;
    }

    // Set cipher suite
    uint16_t ciphers[] = {cipher_id};
    ret = HITLS_CFG_SetCipherSuites(config, ciphers, 1);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to set cipher suite\n");
        HITLS_CFG_FreeConfig(config);
        free(buffer);
        return -1;
    }

    HITLS_CFG_SetCheckKeyUsage(config, false);

    // Load CA certificates
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CA_CERT_FILE, &rootCA);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to parse CA cert\n");
        HITLS_CFG_FreeConfig(config);
        free(buffer);
        return -1;
    }
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CA_INTER_FILE, &subCA);
    if (ret != HITLS_SUCCESS) {
        HITLS_X509_CertFree(rootCA);
        HITLS_CFG_FreeConfig(config);
        free(buffer);
        return -1;
    }
    HITLS_CFG_AddCertToStore(config, rootCA, TLS_CERT_STORE_TYPE_DEFAULT, true);
    HITLS_CFG_AddCertToStore(config, subCA, TLS_CERT_STORE_TYPE_DEFAULT, true);

    // Load client certificates (same as handshake test)
    HITLS_CERT_X509 *clientSignCert = HITLS_CFG_ParseCert(config,
        (const uint8_t *)(HITLS_CERTS_PATH "sign.crt"),
        strlen(HITLS_CERTS_PATH "sign.crt") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientSignCert) {
        fprintf(stderr, "[CLIENT] Failed to parse client sign cert\n");
        goto client_cleanup;
    }
    ret = HITLS_CFG_SetTlcpCertificate(config, clientSignCert, true, false);
    HITLS_CFG_FreeCert(config, clientSignCert);
    if (ret != HITLS_SUCCESS) goto client_cleanup;

    HITLS_CERT_Key *clientSignKey = HITLS_CFG_ParseKey(config,
        (const uint8_t *)(HITLS_CERTS_PATH "sign.key"),
        strlen(HITLS_CERTS_PATH "sign.key") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientSignKey) goto client_cleanup;
    ret = HITLS_CFG_SetTlcpPrivateKey(config, clientSignKey, true, false);
    HITLS_CFG_FreeKey(config, clientSignKey);
    if (ret != HITLS_SUCCESS) goto client_cleanup;

    HITLS_CERT_X509 *clientEncCert = HITLS_CFG_ParseCert(config,
        (const uint8_t *)(HITLS_CERTS_PATH "enc.crt"),
        strlen(HITLS_CERTS_PATH "enc.crt") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientEncCert) goto client_cleanup;
    ret = HITLS_CFG_SetTlcpCertificate(config, clientEncCert, true, true);
    HITLS_CFG_FreeCert(config, clientEncCert);
    if (ret != HITLS_SUCCESS) goto client_cleanup;

    HITLS_CERT_Key *clientEncKey = HITLS_CFG_ParseKey(config,
        (const uint8_t *)(HITLS_CERTS_PATH "enc.key"),
        strlen(HITLS_CERTS_PATH "enc.key") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientEncKey) goto client_cleanup;
    ret = HITLS_CFG_SetTlcpPrivateKey(config, clientEncKey, true, true);
    HITLS_CFG_FreeKey(config, clientEncKey);
    if (ret != HITLS_SUCCESS) goto client_cleanup;

    // Create socket
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        fprintf(stderr, "[CLIENT] Failed to create socket\n");
        goto client_cleanup;
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, "127.0.0.1", &server_addr.sin_addr);

    // Connect to server
    if (connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        fprintf(stderr, "[CLIENT] Failed to connect\n");
        close(sock);
        goto client_cleanup;
    }

    printf("[CLIENT] Connected to server\n");

    // Create HITLS context
    ctx = HITLS_New(config);
    if (!ctx) {
        fprintf(stderr, "[CLIENT] Failed to create HITLS context\n");
        close(sock);
        goto client_cleanup;
    }

    // Create UIO
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (!uio) {
        HITLS_Free(ctx);
        close(sock);
        goto client_cleanup;
    }

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(sock), &sock);
    if (ret != HITLS_SUCCESS) {
        BSL_UIO_Free(uio);
        HITLS_Free(ctx);
        close(sock);
        goto client_cleanup;
    }

    ret = HITLS_SetUio(ctx, uio);
    if (ret != HITLS_SUCCESS) {
        BSL_UIO_Free(uio);
        HITLS_Free(ctx);
        close(sock);
        goto client_cleanup;
    }

    // Perform handshake
    ret = HITLS_Connect(ctx);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Handshake failed: 0x%x\n", ret);
        HITLS_Close(ctx);
        HITLS_Free(ctx);
        close(sock);
        goto client_cleanup;
    }

    printf("[CLIENT] Handshake completed\n");
    printf("[CLIENT] Sending %.2f MB of data...\n", data_size / (1024.0 * 1024.0));

    // Start timer
    test_timer_start(&timer);

    // Send data
    while (total_sent < data_size) {
        size_t to_send = BUFFER_SIZE;
        if (total_sent + to_send > data_size) {
            to_send = data_size - total_sent;
        }

        ret = HITLS_Write(ctx, buffer, to_send, &bytes_sent);
        if (ret != HITLS_SUCCESS) {
            fprintf(stderr, "[CLIENT] Send failed: 0x%x\n", ret);
            break;
        }

        total_sent += bytes_sent;

        if (total_sent % (10 * 1024 * 1024) == 0) {
            printf("[CLIENT] Sent: %.2f MB / %.2f MB\n",
                   total_sent / (1024.0 * 1024.0),
                   data_size / (1024.0 * 1024.0));
        }
    }

    // Stop timer
    test_timer_stop(&timer);

    printf("[CLIENT] Total sent: %.2f MB\n", total_sent / (1024.0 * 1024.0));

    // Wait for acknowledgment
    unsigned char ack_buf[16];
    uint32_t ack_read;
    HITLS_Read(ctx, ack_buf, sizeof(ack_buf), &ack_read);

    // Calculate and print results
    double elapsed = test_timer_elapsed_seconds(&timer);
    double throughput_mbps = (total_sent * 8.0) / (elapsed * 1024.0 * 1024.0);
    double throughput_MBps = total_sent / (elapsed * 1024.0 * 1024.0);
    long rss_kb = test_get_current_rss_kb();
    long peak_rss_kb = test_get_peak_rss_kb();

    const CipherSuite *cs = get_cipher_suite(cipher_id);
    const char *cipher_name = cs ? cs->name : "Unknown";
    const char *cipher_code = cs ? cs->code : "0x????";

    printf("\n");
    printf("========================================\n");
    printf("TLCP Throughput Performance\n");
    printf("========================================\n");
    printf("Test Name: TLCP Data Transfer\n");
    printf("Cipher Suite: %s (%s)\n", cipher_name, cipher_code);
    printf("Data Sent: %.2f MB\n", total_sent / (1024.0 * 1024.0));
    printf("Time Elapsed: %.3f seconds\n", elapsed);
    printf("Throughput: %.2f Mbps\n", throughput_mbps);
    printf("Throughput: %.2f MB/s\n", throughput_MBps);
    printf("Memory (RSS): %.2f MB\n", rss_kb / 1024.0);
    printf("Memory (Peak): %.2f MB\n", peak_rss_kb / 1024.0);
    printf("========================================\n");

    HITLS_Close(ctx);
    HITLS_Free(ctx);
    close(sock);

client_cleanup:
    if (rootCA) HITLS_X509_CertFree(rootCA);
    if (subCA) HITLS_X509_CertFree(subCA);
    if (config) HITLS_CFG_FreeConfig(config);
    if (buffer) free(buffer);
    CRYPT_EAL_Cleanup(0);

    return total_sent == data_size ? 0 : -1;
}

int main(int argc, char *argv[]) {
    pid_t server_pid;
    size_t data_size = TEST_DATA_SIZE;
    uint16_t cipher_id = 0xe051;  // Default: ECDHE-SM2-SM4-GCM-SM3

    if (argc > 1) {
        data_size = atol(argv[1]) * 1024 * 1024;  // Convert MB to bytes
        if (data_size == 0) {
            fprintf(stderr, "Invalid data size: %s\n", argv[1]);
            return 1;
        }
    }

    if (argc > 2) {
        unsigned int temp;
        if (sscanf(argv[2], "%x", &temp) != 1) {
            fprintf(stderr, "Invalid cipher suite ID: %s\n", argv[2]);
            fprintf(stderr, "\nSupported cipher suites:\n");
            for (size_t i = 0; i < sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]); i++) {
                fprintf(stderr, "  %s (%s)\n", CIPHER_SUITES[i].code, CIPHER_SUITES[i].name);
            }
            return 1;
        }
        cipher_id = (uint16_t)temp;

        if (!get_cipher_suite(cipher_id)) {
            fprintf(stderr, "Unsupported cipher suite: 0x%04x\n", cipher_id);
            fprintf(stderr, "\nSupported cipher suites:\n");
            for (size_t i = 0; i < sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]); i++) {
                fprintf(stderr, "  %s (%s)\n", CIPHER_SUITES[i].code, CIPHER_SUITES[i].name);
            }
            return 1;
        }
    }

    printf("==============================================\n");
    printf("  OpenHiTLS TLCP Throughput Performance Test\n");
    printf("==============================================\n");
    printf("\n");

    // Fork server process
    server_pid = fork();
    if (server_pid < 0) {
        fprintf(stderr, "Failed to fork server process\n");
        return 1;
    }

    if (server_pid == 0) {
        // Child process: run server
        int ret = run_server(data_size, cipher_id);
        exit(ret == 0 ? 0 : 1);
    }

    // Parent process: run client
    int ret = run_client(data_size, cipher_id);

    // Wait for server to finish
    kill(server_pid, SIGTERM);
    int status;
    waitpid(server_pid, &status, 0);

    printf("\n");
    printf("==============================================\n");
    printf("  Test completed\n");
    printf("==============================================\n");
    printf("\n");

    return ret == 0 ? 0 : 1;
}
