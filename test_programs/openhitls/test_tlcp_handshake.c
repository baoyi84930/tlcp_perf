/*
 * OpenHiTLS TLCP Handshake Performance Test
 *
 * Tests TLCP handshake performance using OpenHiTLS library
 * Uses multi-process model: server in child process, client in parent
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
#include "hitls_error.h"
#include "hitls_pki_cert.h"
#include "../common/test_utils.h"

#define SERVER_PORT 8447
#define TEST_HANDSHAKES 500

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

// ============================================================================
// 证书配置说明 (Certificate Configuration)
// ============================================================================
//
// 当前使用OpenHiTLS自带demo证书（临时方案）
// Currently using OpenHiTLS built-in demo certificates (temporary solution)
//
// 原因：certs目录下的证书使用GmSSL的国密加密方案（PBKDF2-HMAC-SM3 + SM4-CBC）
// Reason: Certificates in certs/ use GmSSL's encryption (PBKDF2-HMAC-SM3 + SM4-CBC)
//        OpenHiTLS对此加密方案的支持需要进一步调试
//        OpenHiTLS support for this encryption needs further debugging
//
// TODO: 问题解决后，取消下面注释的行，注释掉HITLS_CERTS_PATH相关配置
// TODO: After issue resolved, uncomment lines below and comment out HITLS_CERTS_PATH config
//
// 使用certs目录证书的配置（与GmSSL/Tongsuo一致）:
// Configuration to use certs/ directory (same as GmSSL/Tongsuo):
// ----------------------------------------------------------------------------
// #define CA_CERT_FILE "../../certs/ca.crt"
// #define CA_INTER_FILE ""  // No intermediate cert in certs/
// #define SERVER_SIGN_CERT_FILE "../../certs/server_sign.crt"
// #define SERVER_SIGN_KEY_FILE "../../certs/server_sign.key"
// #define SERVER_ENC_CERT_FILE "../../certs/server_enc.crt"
// #define SERVER_ENC_KEY_FILE "../../certs/server_enc.key"
// #define KEY_PASSWORD "1234"
//
// 还需要在run_server()和run_client()中启用密码回调:
// Also need to enable password callback in run_server() and run_client():
//   HITLS_CFG_SetDefaultPasswordCbUserdata(config, (void *)KEY_PASSWORD);
//   HITLS_CFG_SetDefaultPasswordCb(config, password_callback);
// ----------------------------------------------------------------------------

// 当前配置：使用OpenHiTLS demo证书（未加密）
// Current configuration: Using OpenHiTLS demo certificates (unencrypted)
#define HITLS_CERTS_PATH "../../openHiTLS/testcode/testdata/tls/certificate/der/sm2_with_userid/"
#define CA_CERT_FILE HITLS_CERTS_PATH "ca.crt"
#define CA_INTER_FILE HITLS_CERTS_PATH "inter.crt"
#define SERVER_SIGN_CERT_FILE HITLS_CERTS_PATH "sign.crt"
#define SERVER_SIGN_KEY_FILE HITLS_CERTS_PATH "sign.key"
#define SERVER_ENC_CERT_FILE HITLS_CERTS_PATH "enc.crt"
#define SERVER_ENC_KEY_FILE HITLS_CERTS_PATH "enc.key"

// ============================================================================

// Password callback for encrypted private keys
static int password_callback(char *buf, int size, int rwflag, void *userdata)
{
    const char *passwd = (const char *)userdata;
    int passwd_len;

    (void)rwflag; // Unused

    if (!passwd || !buf)
        return 0;

    passwd_len = (int)strlen(passwd);
    if (passwd_len >= size)
        passwd_len = size - 1;

    memcpy(buf, passwd, passwd_len);
    buf[passwd_len] = '\0';
    return passwd_len;
}

static int32_t HiTLSInit()
{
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
int run_server(int num_handshakes, uint16_t cipher_id) {
    int server_sock, client_sock;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    HITLS_X509_Cert *rootCA = NULL;
    int ret;
    int handshakes_done = 0;

    if (HiTLSInit() != 0) {
        return -1;
    }

    // Create TLCP config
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

    // Disable client verification for testing
    ret = HITLS_CFG_SetClientVerifySupport(config, false);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to disable client verify: %d\n", ret);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Disable key usage check
    ret = HITLS_CFG_SetCheckKeyUsage(config, false);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to disable key usage check: %d\n", ret);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Load CA certificate and intermediate certificate
    HITLS_X509_Cert *subCA = NULL;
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

    // Load and set signing certificate
    HITLS_CERT_X509 *signCert = NULL;
    signCert = HITLS_CFG_ParseCert(config, (const uint8_t *)SERVER_SIGN_CERT_FILE,
        strlen(SERVER_SIGN_CERT_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (signCert == NULL) {
        fprintf(stderr, "[SERVER] Failed to parse signing cert\n");
        goto cleanup;
    }
    ret = HITLS_CFG_SetTlcpCertificate(config, signCert, true, false);
    HITLS_CFG_FreeCert(config, signCert);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to set signing cert: %d\n", ret);
        goto cleanup;
    }

    // Load and set signing private key
    HITLS_CERT_Key *signKey = NULL;
    signKey = HITLS_CFG_ParseKey(config, (const uint8_t *)SERVER_SIGN_KEY_FILE,
        strlen(SERVER_SIGN_KEY_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (signKey == NULL) {
        fprintf(stderr, "[SERVER] Failed to parse signing key\n");
        goto cleanup;
    }
    ret = HITLS_CFG_SetTlcpPrivateKey(config, signKey, true, false);
    HITLS_CFG_FreeKey(config, signKey);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to set signing key: %d\n", ret);
        goto cleanup;
    }

    // Load and set encryption certificate
    HITLS_CERT_X509 *encCert = NULL;
    encCert = HITLS_CFG_ParseCert(config, (const uint8_t *)SERVER_ENC_CERT_FILE,
        strlen(SERVER_ENC_CERT_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (encCert == NULL) {
        fprintf(stderr, "[SERVER] Failed to parse encryption cert\n");
        goto cleanup;
    }
    ret = HITLS_CFG_SetTlcpCertificate(config, encCert, true, true);
    HITLS_CFG_FreeCert(config, encCert);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to set encryption cert: %d\n", ret);
        goto cleanup;
    }

    // Load and set encryption private key
    HITLS_CERT_Key *encKey = NULL;
    encKey = HITLS_CFG_ParseKey(config, (const uint8_t *)SERVER_ENC_KEY_FILE,
        strlen(SERVER_ENC_KEY_FILE) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (encKey == NULL) {
        fprintf(stderr, "[SERVER] Failed to parse encryption key\n");
        goto cleanup;
    }
    ret = HITLS_CFG_SetTlcpPrivateKey(config, encKey, true, true);
    HITLS_CFG_FreeKey(config, encKey);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[SERVER] Failed to set encryption key: %d\n", ret);
        goto cleanup;
    }

    // Create server socket
    server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock < 0) {
        fprintf(stderr, "[SERVER] Failed to create socket: %s\n", strerror(errno));
        goto cleanup;
    }

    // Set socket options
    int opt = 1;
    setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    // Bind socket
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(SERVER_PORT);

    if (bind(server_sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        fprintf(stderr, "[SERVER] Failed to bind: %s\n", strerror(errno));
        close(server_sock);
        goto cleanup;
    }

    // Listen
    if (listen(server_sock, 10) < 0) {
        fprintf(stderr, "[SERVER] Failed to listen: %s\n", strerror(errno));
        close(server_sock);
        goto cleanup;
    }

    printf("[SERVER] Listening on port %d\n", SERVER_PORT);

    // Accept connections and perform handshakes
    while (handshakes_done < num_handshakes) {
        client_sock = accept(server_sock, (struct sockaddr*)&client_addr, &client_len);
        if (client_sock < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[SERVER] Accept failed: %s\n", strerror(errno));
            break;
        }

        // Create HITLS context
        ctx = HITLS_New(config);
        if (ctx == NULL) {
            fprintf(stderr, "[SERVER] Failed to create HITLS context\n");
            close(client_sock);
            continue;
        }

        // Create UIO and set file descriptor
        uio = BSL_UIO_New(BSL_UIO_TcpMethod());
        if (uio == NULL) {
            fprintf(stderr, "[SERVER] Failed to create UIO\n");
            HITLS_Free(ctx);
            close(client_sock);
            continue;
        }

        ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(client_sock), &client_sock);
        if (ret != HITLS_SUCCESS) {
            fprintf(stderr, "[SERVER] Failed to set UIO fd: %d\n", ret);
            BSL_UIO_Free(uio);
            HITLS_Free(ctx);
            close(client_sock);
            continue;
        }

        // Set UIO to HITLS context
        ret = HITLS_SetUio(ctx, uio);
        if (ret != HITLS_SUCCESS) {
            fprintf(stderr, "[SERVER] Failed to set UIO: %d\n", ret);
            BSL_UIO_Free(uio);
            HITLS_Free(ctx);
            close(client_sock);
            continue;
        }

        // Perform handshake
        ret = HITLS_Accept(ctx);
        if (ret == HITLS_SUCCESS) {
            handshakes_done++;
            if (handshakes_done % 100 == 0) {
                printf("[SERVER] Progress: %d/%d handshakes\n", handshakes_done, num_handshakes);
            }
        } else {
            fprintf(stderr, "[SERVER] Handshake %d failed: 0x%x\n", handshakes_done + 1, ret);
        }

        // Cleanup
        HITLS_Close(ctx);
        HITLS_Free(ctx);
        close(client_sock);
    }

    close(server_sock);

cleanup:
    HITLS_X509_CertFree(rootCA);
    HITLS_X509_CertFree(subCA);
    HITLS_CFG_FreeConfig(config);

    printf("[SERVER] Completed %d handshakes\n", handshakes_done);
    return handshakes_done == num_handshakes ? 0 : -1;
}

// Client process function
int run_client(int num_handshakes, uint16_t cipher_id) {
    struct sockaddr_in server_addr;
    HITLS_Config *config = NULL;
    HITLS_X509_Cert *rootCA = NULL;
    HITLS_X509_Cert *subCA = NULL;
    test_timer_t timer;
    int handshakes_done = 0;
    int failed = 0;

    // Give server time to start
    sleep(1);

    if (HiTLSInit() != 0) {
        return -1;
    }

    // Create TLCP config
    config = HITLS_CFG_NewTLCPConfig();
    if (config == NULL) {
        fprintf(stderr, "[CLIENT] Failed to create TLCP config\n");
        return -1;
    }

    // Set cipher suite
    uint16_t ciphers[] = {cipher_id};
    int ret = HITLS_CFG_SetCipherSuites(config, ciphers, 1);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to set cipher suite: 0x%x\n", ret);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Disable key usage check for testing
    ret = HITLS_CFG_SetCheckKeyUsage(config, false);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to disable key usage check: %d\n", ret);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Load CA certificate and intermediate certificate
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CA_CERT_FILE, &rootCA);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to parse CA cert: %d\n", ret);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CA_INTER_FILE, &subCA);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to parse intermediate cert: %d\n", ret);
        HITLS_X509_CertFree(rootCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    HITLS_CFG_AddCertToStore(config, rootCA, TLS_CERT_STORE_TYPE_DEFAULT, true);
    HITLS_CFG_AddCertToStore(config, subCA, TLS_CERT_STORE_TYPE_DEFAULT, true);

    // Load client signing certificate
    HITLS_CERT_X509 *clientSignCert = HITLS_CFG_ParseCert(config,
        (const uint8_t *)(HITLS_CERTS_PATH "sign.crt"),
        strlen(HITLS_CERTS_PATH "sign.crt") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientSignCert) {
        fprintf(stderr, "[CLIENT] Failed to parse client sign cert\n");
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    ret = HITLS_CFG_SetTlcpCertificate(config, clientSignCert, true, false);
    HITLS_CFG_FreeCert(config, clientSignCert);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to set client sign cert: 0x%x\n", ret);
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Load client signing key
    HITLS_CERT_Key *clientSignKey = HITLS_CFG_ParseKey(config,
        (const uint8_t *)(HITLS_CERTS_PATH "sign.key"),
        strlen(HITLS_CERTS_PATH "sign.key") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientSignKey) {
        fprintf(stderr, "[CLIENT] Failed to parse client sign key\n");
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    ret = HITLS_CFG_SetTlcpPrivateKey(config, clientSignKey, true, false);
    HITLS_CFG_FreeKey(config, clientSignKey);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to set client sign key: 0x%x\n", ret);
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Load client encryption certificate
    HITLS_CERT_X509 *clientEncCert = HITLS_CFG_ParseCert(config,
        (const uint8_t *)(HITLS_CERTS_PATH "enc.crt"),
        strlen(HITLS_CERTS_PATH "enc.crt") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientEncCert) {
        fprintf(stderr, "[CLIENT] Failed to parse client enc cert\n");
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    ret = HITLS_CFG_SetTlcpCertificate(config, clientEncCert, true, true);
    HITLS_CFG_FreeCert(config, clientEncCert);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to set client enc cert: 0x%x\n", ret);
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Load client encryption key
    HITLS_CERT_Key *clientEncKey = HITLS_CFG_ParseKey(config,
        (const uint8_t *)(HITLS_CERTS_PATH "enc.key"),
        strlen(HITLS_CERTS_PATH "enc.key") + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_BUTT);
    if (!clientEncKey) {
        fprintf(stderr, "[CLIENT] Failed to parse client enc key\n");
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }
    ret = HITLS_CFG_SetTlcpPrivateKey(config, clientEncKey, true, true);
    HITLS_CFG_FreeKey(config, clientEncKey);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "[CLIENT] Failed to set client enc key: 0x%x\n", ret);
        HITLS_X509_CertFree(rootCA);
        HITLS_X509_CertFree(subCA);
        HITLS_CFG_FreeConfig(config);
        return -1;
    }

    // Prepare server address
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, "127.0.0.1", &server_addr.sin_addr);

    printf("[CLIENT] Starting handshake performance test...\n");
    printf("[CLIENT] Target: %d handshakes\n", num_handshakes);

    // Start timer
    test_timer_start(&timer);

    // Perform handshakes
    for (int i = 0; i < num_handshakes; i++) {
        int sock;
        HITLS_Ctx *ctx;
        BSL_UIO *uio = NULL;

        // Create socket
        sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            fprintf(stderr, "[CLIENT] Failed to create socket: %s\n", strerror(errno));
            failed++;
            continue;
        }

        // Connect to server
        if (connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
            fprintf(stderr, "[CLIENT] Failed to connect: %s\n", strerror(errno));
            close(sock);
            failed++;
            continue;
        }

        // Create HITLS context
        ctx = HITLS_New(config);
        if (ctx == NULL) {
            fprintf(stderr, "[CLIENT] Failed to create HITLS context\n");
            close(sock);
            failed++;
            continue;
        }

        // Create UIO and set file descriptor
        uio = BSL_UIO_New(BSL_UIO_TcpMethod());
        if (uio == NULL) {
            fprintf(stderr, "[CLIENT] Failed to create UIO\n");
            HITLS_Free(ctx);
            close(sock);
            failed++;
            continue;
        }

        ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(sock), &sock);
        if (ret != HITLS_SUCCESS) {
            fprintf(stderr, "[CLIENT] Failed to set UIO fd: %d\n", ret);
            BSL_UIO_Free(uio);
            HITLS_Free(ctx);
            close(sock);
            failed++;
            continue;
        }

        // Set UIO to HITLS context
        ret = HITLS_SetUio(ctx, uio);
        if (ret != HITLS_SUCCESS) {
            fprintf(stderr, "[CLIENT] Failed to set UIO: %d\n", ret);
            BSL_UIO_Free(uio);
            HITLS_Free(ctx);
            close(sock);
            failed++;
            continue;
        }

        // Perform handshake
        ret = HITLS_Connect(ctx);
        if (ret == HITLS_SUCCESS) {
            handshakes_done++;
        } else {
            fprintf(stderr, "[CLIENT] Handshake %d failed: 0x%x\n", i + 1, ret);
            failed++;
        }

        // Cleanup
        HITLS_Close(ctx);
        HITLS_Free(ctx);
        close(sock);

        // Progress indicator
        if ((i + 1) % 100 == 0) {
            printf("[CLIENT] Progress: %d/%d handshakes\n", i + 1, num_handshakes);
        }
    }

    // Stop timer
    test_timer_stop(&timer);

    // Cleanup
    HITLS_X509_CertFree(rootCA);
    HITLS_X509_CertFree(subCA);
    HITLS_CFG_FreeConfig(config);

    // Calculate and print results
    double elapsed = test_timer_elapsed_seconds(&timer);
    double handshakes_per_sec = handshakes_done / elapsed;
    double avg_latency_ms = (elapsed * 1000.0) / handshakes_done;
    long rss_kb = test_get_current_rss_kb();
    long peak_rss_kb = test_get_peak_rss_kb();

    const CipherSuite *cs = get_cipher_suite(cipher_id);
    const char *cipher_name = cs ? cs->name : "Unknown";
    const char *cipher_code = cs ? cs->code : "0x????";

    printf("\n");
    printf("========================================\n");
    printf("TLCP Handshake Performance\n");
    printf("========================================\n");
    printf("Test Name: TLCP Full Handshake\n");
    printf("Cipher Suite: %s (%s)\n", cipher_name, cipher_code);
    printf("Handshakes: %d (Success: %d, Failed: %d)\n",
           num_handshakes, handshakes_done, failed);
    printf("Time Elapsed: %.3f seconds\n", elapsed);
    printf("Handshakes/sec: %.2f\n", handshakes_per_sec);
    printf("Avg Latency: %.2f ms\n", avg_latency_ms);
    printf("Memory (RSS): %.2f MB\n", rss_kb / 1024.0);
    printf("Memory (Peak): %.2f MB\n", peak_rss_kb / 1024.0);
    printf("========================================\n");

    return handshakes_done == num_handshakes ? 0 : -1;
}

int main(int argc, char *argv[]) {
    pid_t server_pid;
    int status;
    int num_handshakes = TEST_HANDSHAKES;
    uint16_t cipher_id = 0xe051;  // Default: ECDHE-SM2-SM4-GCM-SM3

    if (argc > 1) {
        num_handshakes = atoi(argv[1]);
        if (num_handshakes <= 0) {
            fprintf(stderr, "Invalid number of handshakes: %s\n", argv[1]);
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
    printf("  OpenHiTLS TLCP Handshake Performance Test\n");
    printf("==============================================\n");
    printf("\n");

    // Fork server process
    server_pid = fork();

    if (server_pid < 0) {
        fprintf(stderr, "Failed to fork server process: %s\n", strerror(errno));
        return 1;
    }

    if (server_pid == 0) {
        // Child process: run server
        int ret = run_server(num_handshakes, cipher_id);
        exit(ret == 0 ? 0 : 1);
    }

    // Parent process: run client
    int ret = run_client(num_handshakes, cipher_id);

    // Wait for server to finish
    kill(server_pid, SIGTERM);
    waitpid(server_pid, &status, 0);

    printf("\n");
    printf("==============================================\n");
    printf("  Test completed\n");
    printf("==============================================\n");
    printf("\n");

    return ret == 0 ? 0 : 1;
}
