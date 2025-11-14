/*
 * GmSSL TLCP Throughput Performance Test
 *
 * Tests TLCP data transfer throughput using GmSSL library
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
#include <gmssl/tls.h>
#include <gmssl/error.h>
#include "../common/test_utils.h"

#define SERVER_PORT 8444
#define TEST_DATA_SIZE (100 * 1024 * 1024)  // 100 MB
#define BUFFER_SIZE (64 * 1024)              // 64 KB buffer

// Cipher suite definitions
typedef struct {
    int id;
    const char *name;
    const char *code;
} CipherSuite;

static const CipherSuite CIPHER_SUITES[] = {
    {0xe051, "ECDHE-SM2-SM4-GCM-SM3", "0xe051"},
    {0xe011, "ECDHE-SM2-SM4-CBC-SM3", "0xe011"},
    {0xe053, "ECC-SM2-SM4-GCM-SM3", "0xe053"},
    {0xe013, "ECC-SM2-SM4-CBC-SM3", "0xe013"},
};

static const CipherSuite* get_cipher_suite(int cipher_id) {
    for (size_t i = 0; i < sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]); i++) {
        if (CIPHER_SUITES[i].id == cipher_id) {
            return &CIPHER_SUITES[i];
        }
    }
    return NULL;
}

#define CA_CERT_FILE "../../certs/ca.crt"
#define SERVER_CERT_CHAIN_FILE "../../certs/server_chain.crt"
#define SERVER_SIGN_KEY_FILE "../../certs/server_sign.key"
#define SERVER_ENC_KEY_FILE "../../certs/server_enc.key"
#define KEY_PASSWORD "1234"

// Server process function
int run_server(size_t expected_bytes, int cipher_id) {
    int server_sock, client_sock;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    TLS_CTX ctx;
    TLS_CONNECT conn;
    unsigned char buffer[BUFFER_SIZE];
    size_t total_received = 0;
    size_t bytes_read;
    int ret;

    // Initialize TLS context
    memset(&ctx, 0, sizeof(ctx));
    if (tls_ctx_init(&ctx, TLS_protocol_tlcp, TLS_server_mode) != 1) {
        fprintf(stderr, "[SERVER] Failed to initialize TLS context\n");
        return -1;
    }

    // Set server certificates
    if (tls_ctx_set_tlcp_server_certificate_and_keys(&ctx,
        SERVER_CERT_CHAIN_FILE, SERVER_SIGN_KEY_FILE, KEY_PASSWORD,
        SERVER_ENC_KEY_FILE, KEY_PASSWORD) != 1) {
        fprintf(stderr, "[SERVER] Failed to set server certificates\n");
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    // Set cipher suite
    if (tls_ctx_set_cipher_suites(&ctx, &cipher_id, 1) != 1) {
        fprintf(stderr, "[SERVER] Failed to set cipher suite\n");
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    // Create server socket
    server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock < 0) {
        fprintf(stderr, "[SERVER] Failed to create socket: %s\n", strerror(errno));
        tls_ctx_cleanup(&ctx);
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
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    // Listen
    if (listen(server_sock, 1) < 0) {
        fprintf(stderr, "[SERVER] Failed to listen: %s\n", strerror(errno));
        close(server_sock);
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    printf("[SERVER] Listening on port %d\n", SERVER_PORT);

    // Accept connection
    client_sock = accept(server_sock, (struct sockaddr*)&client_addr, &client_len);
    if (client_sock < 0) {
        fprintf(stderr, "[SERVER] Accept failed: %s\n", strerror(errno));
        close(server_sock);
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    printf("[SERVER] Client connected\n");

    // Initialize TLS connection
    memset(&conn, 0, sizeof(conn));
    if (tls_init(&conn, &ctx) != 1) {
        fprintf(stderr, "[SERVER] Failed to init TLS connection\n");
        close(client_sock);
        close(server_sock);
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    tls_set_socket(&conn, client_sock);

    // Perform handshake
    ret = tls_do_handshake(&conn);
    if (ret != 1) {
        fprintf(stderr, "[SERVER] Handshake failed\n");
        tls_cleanup(&conn);
        close(client_sock);
        close(server_sock);
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    printf("[SERVER] Handshake completed, receiving data...\n");

    // Receive data
    while (total_received < expected_bytes) {
        ret = tls_recv(&conn, buffer, BUFFER_SIZE, &bytes_read);
        if (ret != 1) {
            if (ret == 0) {
                // Connection closed
                break;
            }
            fprintf(stderr, "[SERVER] Receive failed\n");
            break;
        }

        total_received += bytes_read;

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
    size_t ack_sent;
    tls_send(&conn, (const uint8_t*)ack, strlen(ack), &ack_sent);

    // Cleanup
    tls_shutdown(&conn);
    tls_cleanup(&conn);
    close(client_sock);
    close(server_sock);
    tls_ctx_cleanup(&ctx);

    return 0;
}

// Client process function
int run_client(size_t data_size, int cipher_id) {
    struct sockaddr_in server_addr;
    TLS_CTX ctx;
    TLS_CONNECT conn;
    unsigned char *buffer;
    size_t total_sent = 0;
    size_t bytes_sent;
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

    // Initialize TLS context
    memset(&ctx, 0, sizeof(ctx));
    if (tls_ctx_init(&ctx, TLS_protocol_tlcp, TLS_client_mode) != 1) {
        fprintf(stderr, "[CLIENT] Failed to initialize TLS context\n");
        free(buffer);
        return -1;
    }

    // Set CA certificates
    if (tls_ctx_set_ca_certificates(&ctx, CA_CERT_FILE, 1) != 1) {
        fprintf(stderr, "[CLIENT] Failed to set CA certificates\n");
        tls_ctx_cleanup(&ctx);
        free(buffer);
        return -1;
    }

    // Set cipher suite
    if (tls_ctx_set_cipher_suites(&ctx, &cipher_id, 1) != 1) {
        fprintf(stderr, "[CLIENT] Failed to set cipher suite\n");
        tls_ctx_cleanup(&ctx);
        free(buffer);
        return -1;
    }

    // Create socket
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        fprintf(stderr, "[CLIENT] Failed to create socket: %s\n", strerror(errno));
        tls_ctx_cleanup(&ctx);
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
        tls_ctx_cleanup(&ctx);
        free(buffer);
        return -1;
    }

    printf("[CLIENT] Connected to server\n");

    // Initialize TLS connection
    memset(&conn, 0, sizeof(conn));
    if (tls_init(&conn, &ctx) != 1) {
        fprintf(stderr, "[CLIENT] Failed to init TLS connection\n");
        close(sock);
        tls_ctx_cleanup(&ctx);
        free(buffer);
        return -1;
    }

    tls_set_socket(&conn, sock);

    // Perform handshake
    ret = tls_do_handshake(&conn);
    if (ret != 1) {
        fprintf(stderr, "[CLIENT] Handshake failed\n");
        tls_cleanup(&conn);
        close(sock);
        tls_ctx_cleanup(&ctx);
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

        ret = tls_send(&conn, buffer, to_send, &bytes_sent);
        if (ret != 1) {
            fprintf(stderr, "[CLIENT] Send failed\n");
            break;
        }

        total_sent += bytes_sent;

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
    size_t ack_len;
    tls_recv(&conn, ack, sizeof(ack), &ack_len);

    // Calculate results
    double elapsed = test_timer_elapsed_seconds(&timer);
    double throughput_mbps = (total_sent / (1024.0 * 1024.0)) / elapsed;
    long rss_kb = test_get_current_rss_kb();
    long peak_rss_kb = test_get_peak_rss_kb();

    const CipherSuite *cs = get_cipher_suite(cipher_id);
    const char *cipher_name = cs ? cs->name : "Unknown";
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
    tls_shutdown(&conn);
    tls_cleanup(&conn);
    close(sock);
    tls_ctx_cleanup(&ctx);
    free(buffer);

    return total_sent == data_size ? 0 : -1;
}

int main(int argc, char *argv[]) {
    pid_t server_pid;
    int status;
    size_t data_size = TEST_DATA_SIZE;
    int cipher_id = 0xe051;  // Default: ECDHE-SM2-SM4-GCM-SM3

    if (argc > 1) {
        data_size = atoll(argv[1]) * 1024 * 1024;  // Input in MB
        if (data_size <= 0) {
            fprintf(stderr, "Invalid data size: %s MB\n", argv[1]);
            return 1;
        }
    }

    if (argc > 2) {
        if (sscanf(argv[2], "%x", &cipher_id) != 1) {
            fprintf(stderr, "Invalid cipher suite ID: %s\n", argv[2]);
            fprintf(stderr, "\nSupported cipher suites:\n");
            for (size_t i = 0; i < sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]); i++) {
                fprintf(stderr, "  %s (%s)\n", CIPHER_SUITES[i].code, CIPHER_SUITES[i].name);
            }
            return 1;
        }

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
    printf("  GmSSL TLCP Throughput Performance Test\n");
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
        int ret = run_server(data_size, cipher_id);
        exit(ret == 0 ? 0 : 1);
    }

    // Parent process: run client
    int ret = run_client(data_size, cipher_id);

    // Wait for server to finish
    waitpid(server_pid, &status, 0);

    printf("\n");
    printf("==============================================\n");
    printf("  Test completed\n");
    printf("==============================================\n");
    printf("\n");

    return ret == 0 ? 0 : 1;
}
