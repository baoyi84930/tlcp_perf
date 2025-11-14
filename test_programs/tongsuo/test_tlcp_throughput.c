/*
 * Tongsuo TLCP Throughput Performance Test
 *
 * Tests TLCP data transfer throughput using Tongsuo library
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
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "../common/test_utils.h"

#define SERVER_PORT 8446
#define TEST_DATA_SIZE (100 * 1024 * 1024)  // 100 MB
#define BUFFER_SIZE (64 * 1024)              // 64 KB buffer

// Cipher suite definitions
typedef struct {
    const char *name;
    const char *code;
} CipherSuite;

static const CipherSuite CIPHER_SUITES[] = {
    {"ECDHE-SM2-SM4-GCM-SM3", "0xe051"},
    {"ECDHE-SM2-SM4-CBC-SM3", "0xe011"},
    {"ECC-SM2-SM4-GCM-SM3", "0xe053"},
    {"ECC-SM2-SM4-CBC-SM3", "0xe013"},
};

static const CipherSuite* get_cipher_suite(const char *cipher_name) {
    for (size_t i = 0; i < sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]); i++) {
        if (strcmp(CIPHER_SUITES[i].name, cipher_name) == 0) {
            return &CIPHER_SUITES[i];
        }
    }
    return NULL;
}

// Use Tongsuo's official test certificates
#define CA_CERT_FILE "../../Tongsuo/test/certs/sm2/chain-ca.crt"
#define SERVER_SIGN_CERT_FILE "../../Tongsuo/test/certs/sm2/server_sign.crt"
#define SERVER_SIGN_KEY_FILE "../../Tongsuo/test/certs/sm2/server_sign.key"
#define SERVER_ENC_CERT_FILE "../../Tongsuo/test/certs/sm2/server_enc.crt"
#define SERVER_ENC_KEY_FILE "../../Tongsuo/test/certs/sm2/server_enc.key"
#define CLIENT_SIGN_CERT_FILE "../../Tongsuo/test/certs/sm2/client_sign.crt"
#define CLIENT_SIGN_KEY_FILE "../../Tongsuo/test/certs/sm2/client_sign.key"
#define CLIENT_ENC_CERT_FILE "../../Tongsuo/test/certs/sm2/client_enc.crt"
#define CLIENT_ENC_KEY_FILE "../../Tongsuo/test/certs/sm2/client_enc.key"
#define KEY_PASSWORD ""  // No password for Tongsuo test certs

// Password callback for loading encrypted keys
static int password_callback(char *buf, int size, int rwflag, void *userdata) {
    (void)rwflag;
    (void)userdata;
    strncpy(buf, KEY_PASSWORD, size);
    buf[size - 1] = '\0';
    return strlen(buf);
}

// Server process function
int run_server(size_t expected_bytes, const char *cipher_name) {
    int server_sock, client_sock;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    unsigned char buffer[BUFFER_SIZE];
    size_t total_received = 0;
    int ret;

    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    // Create SSL context
    ctx = SSL_CTX_new(NTLS_server_method());
    if (!ctx) {
        fprintf(stderr, "[SERVER] Failed to create SSL context\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    // Enable NTLS
    SSL_CTX_enable_ntls(ctx);

    // Set cipher suite
    if (!SSL_CTX_set_cipher_list(ctx, cipher_name)) {
        fprintf(stderr, "[SERVER] Failed to set cipher suite: %s\n", cipher_name);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Set password callback
    SSL_CTX_set_default_passwd_cb(ctx, password_callback);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, NULL);

    // Load CA certificate for client cert verification
    if (!SSL_CTX_load_verify_locations(ctx, CA_CERT_FILE, NULL)) {
        fprintf(stderr, "[SERVER] Failed to load CA certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Set verify mode to VERIFY_PEER (optional client cert)
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    // Load server certificates
    if (SSL_CTX_use_sign_certificate_file(ctx, SERVER_SIGN_CERT_FILE, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_sign_PrivateKey_file(ctx, SERVER_SIGN_KEY_FILE, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_enc_certificate_file(ctx, SERVER_ENC_CERT_FILE, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_enc_PrivateKey_file(ctx, SERVER_ENC_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[SERVER] Failed to load certificates\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Create server socket
    server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock < 0) {
        fprintf(stderr, "[SERVER] Failed to create socket: %s\n", strerror(errno));
        SSL_CTX_free(ctx);
        return -1;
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
        SSL_CTX_free(ctx);
        return -1;
    }

    // Listen
    if (listen(server_sock, 1) < 0) {
        fprintf(stderr, "[SERVER] Failed to listen: %s\n", strerror(errno));
        close(server_sock);
        SSL_CTX_free(ctx);
        return -1;
    }

    printf("[SERVER] Listening on port %d\n", SERVER_PORT);

    // Accept connection
    client_sock = accept(server_sock, (struct sockaddr*)&client_addr, &client_len);
    if (client_sock < 0) {
        fprintf(stderr, "[SERVER] Accept failed: %s\n", strerror(errno));
        close(server_sock);
        SSL_CTX_free(ctx);
        return -1;
    }

    printf("[SERVER] Client connected\n");

    // Create SSL object
    ssl = SSL_new(ctx);
    if (!ssl) {
        fprintf(stderr, "[SERVER] Failed to create SSL object\n");
        close(client_sock);
        close(server_sock);
        SSL_CTX_free(ctx);
        return -1;
    }

    SSL_set_fd(ssl, client_sock);

    // Perform handshake
    ret = SSL_accept(ssl);
    if (ret != 1) {
        fprintf(stderr, "[SERVER] Handshake failed\n");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(client_sock);
        close(server_sock);
        SSL_CTX_free(ctx);
        return -1;
    }

    printf("[SERVER] Handshake completed, receiving data...\n");

    // Receive data
    while (total_received < expected_bytes) {
        ret = SSL_read(ssl, buffer, BUFFER_SIZE);
        if (ret <= 0) {
            int ssl_err = SSL_get_error(ssl, ret);
            if (ssl_err == SSL_ERROR_ZERO_RETURN) {
                // Connection closed
                break;
            }
            fprintf(stderr, "[SERVER] Receive failed: SSL error %d\n", ssl_err);
            break;
        }

        total_received += ret;

        // Progress indicator
        if (total_received % (10 * 1024 * 1024) == 0 || total_received >= expected_bytes) {
            printf("[SERVER] Received: %.2f MB / %.2f MB\n",
                   total_received / (1024.0 * 1024.0),
                   expected_bytes / (1024.0 * 1024.0));
        }
    }

    printf("[SERVER] Total received: %.2f MB\n", total_received / (1024.0 * 1024.0));

    // Send acknowledgment
    const char *ack = "OK";
    SSL_write(ssl, ack, strlen(ack));

    // Cleanup
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(client_sock);
    close(server_sock);
    SSL_CTX_free(ctx);

    return 0;
}

// Client process function
int run_client(size_t data_size, const char *cipher_name) {
    struct sockaddr_in server_addr;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    unsigned char *buffer;
    size_t total_sent = 0;
    test_timer_t timer;
    int sock;
    int ret;

    // Give server time to start
    sleep(1);

    // Allocate buffer
    buffer = (unsigned char*)malloc(BUFFER_SIZE);
    if (!buffer) {
        fprintf(stderr, "[CLIENT] Failed to allocate buffer\n");
        return -1;
    }

    // Fill buffer with test data
    test_generate_pattern_data(buffer, BUFFER_SIZE, 0xAA);

    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    // Create SSL context
    ctx = SSL_CTX_new(NTLS_client_method());
    if (!ctx) {
        fprintf(stderr, "[CLIENT] Failed to create SSL context\n");
        ERR_print_errors_fp(stderr);
        free(buffer);
        return -1;
    }

    // Enable NTLS
    SSL_CTX_enable_ntls(ctx);

    // Set cipher suite
    if (!SSL_CTX_set_cipher_list(ctx, cipher_name)) {
        fprintf(stderr, "[CLIENT] Failed to set cipher suite: %s\n", cipher_name);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    // Set password callback
    SSL_CTX_set_default_passwd_cb(ctx, password_callback);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, NULL);

    // Load client signing certificate and key
    if (SSL_CTX_use_sign_certificate_file(ctx, CLIENT_SIGN_CERT_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[CLIENT] Failed to load client signing certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    if (SSL_CTX_use_sign_PrivateKey_file(ctx, CLIENT_SIGN_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[CLIENT] Failed to load client signing key\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    // Load client encryption certificate and key
    if (SSL_CTX_use_enc_certificate_file(ctx, CLIENT_ENC_CERT_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[CLIENT] Failed to load client encryption certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    if (SSL_CTX_use_enc_PrivateKey_file(ctx, CLIENT_ENC_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[CLIENT] Failed to load client encryption key\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    // Load CA certificate
    if (!SSL_CTX_load_verify_locations(ctx, CA_CERT_FILE, NULL)) {
        fprintf(stderr, "[CLIENT] Failed to load CA certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    // Set verification mode to verify server
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    // Create socket
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        fprintf(stderr, "[CLIENT] Failed to create socket: %s\n", strerror(errno));
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    // Prepare server address
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, "127.0.0.1", &server_addr.sin_addr);

    // Connect to server
    if (connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        fprintf(stderr, "[CLIENT] Failed to connect: %s\n", strerror(errno));
        close(sock);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    printf("[CLIENT] Connected to server\n");

    // Create SSL object
    ssl = SSL_new(ctx);
    if (!ssl) {
        fprintf(stderr, "[CLIENT] Failed to create SSL object\n");
        close(sock);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
    }

    SSL_set_fd(ssl, sock);

    // Perform handshake
    ret = SSL_connect(ssl);
    if (ret != 1) {
        fprintf(stderr, "[CLIENT] Handshake failed\n");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        free(buffer);
        return -1;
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

        ret = SSL_write(ssl, buffer, to_send);
        if (ret <= 0) {
            fprintf(stderr, "[CLIENT] Send failed\n");
            ERR_print_errors_fp(stderr);
            break;
        }

        total_sent += ret;

        // Progress indicator
        if (total_sent % (10 * 1024 * 1024) == 0 || total_sent >= data_size) {
            printf("[CLIENT] Sent: %.2f MB / %.2f MB\n",
                   total_sent / (1024.0 * 1024.0),
                   data_size / (1024.0 * 1024.0));
        }
    }

    // Stop timer
    test_timer_stop(&timer);

    // Wait for acknowledgment
    unsigned char ack[10];
    SSL_read(ssl, ack, sizeof(ack));

    // Calculate results
    double elapsed = test_timer_elapsed_seconds(&timer);
    double throughput_mbps = (total_sent / (1024.0 * 1024.0)) / elapsed;
    long rss_kb = test_get_current_rss_kb();
    long peak_rss_kb = test_get_peak_rss_kb();

    const CipherSuite *cs = get_cipher_suite(cipher_name);
    const char *cipher_code = cs ? cs->code : "0x????";

    printf("\n");
    printf("========================================\n");
    printf("TLCP Throughput Performance\n");
    printf("========================================\n");
    printf("Test Name: TLCP Data Transfer (Upload)\n");
    printf("Cipher Suite: %s (%s)\n", cipher_name, cipher_code);
    printf("Data Size: %.2f MB\n", data_size / (1024.0 * 1024.0));
    printf("Time Elapsed: %.3f seconds\n", elapsed);
    printf("Throughput: %.2f MB/s\n", throughput_mbps);
    printf("Buffer Size: %d KB\n", BUFFER_SIZE / 1024);
    printf("Memory (RSS): %.2f MB\n", rss_kb / 1024.0);
    printf("Memory (Peak): %.2f MB\n", peak_rss_kb / 1024.0);
    printf("========================================\n");

    // Cleanup
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx);
    free(buffer);

    return total_sent == data_size ? 0 : -1;
}

int main(int argc, char *argv[]) {
    pid_t server_pid;
    int status;
    size_t data_size = TEST_DATA_SIZE;
    const char *cipher_name = "ECDHE-SM2-SM4-GCM-SM3";  // Default cipher suite

    if (argc > 1) {
        data_size = atoll(argv[1]) * 1024 * 1024;  // Input in MB
        if (data_size <= 0) {
            fprintf(stderr, "Invalid data size: %s MB\n", argv[1]);
            return 1;
        }
    }

    if (argc > 2) {
        cipher_name = argv[2];
        if (!get_cipher_suite(cipher_name)) {
            fprintf(stderr, "Unsupported cipher suite: %s\n", cipher_name);
            fprintf(stderr, "\nSupported cipher suites:\n");
            for (size_t i = 0; i < sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]); i++) {
                fprintf(stderr, "  %s (%s)\n", CIPHER_SUITES[i].name, CIPHER_SUITES[i].code);
            }
            return 1;
        }
    }

    printf("==============================================\n");
    printf("  Tongsuo TLCP Throughput Performance Test\n");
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
        int ret = run_server(data_size, cipher_name);
        exit(ret == 0 ? 0 : 1);
    }

    // Parent process: run client
    int ret = run_client(data_size, cipher_name);

    // Wait for server to finish
    waitpid(server_pid, &status, 0);

    printf("\n");
    printf("==============================================\n");
    printf("  Test completed\n");
    printf("==============================================\n");
    printf("\n");

    return ret == 0 ? 0 : 1;
}
