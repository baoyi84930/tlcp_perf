/*
 * GmSSL TLCP Handshake Performance Test
 *
 * Tests TLCP handshake performance using GmSSL library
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

#define SERVER_PORT 8443
#define TEST_HANDSHAKES 500
#define CA_CERT_FILE "../../certs/ca.crt"
#define SERVER_CERT_CHAIN_FILE "../../certs/server_chain.crt"
#define SERVER_SIGN_KEY_FILE "../../certs/server_sign.key"
#define SERVER_ENC_KEY_FILE "../../certs/server_enc.key"
#define KEY_PASSWORD "1234"

// Cipher suite structure
typedef struct {
    int id;
    const char *name;
    const char *code;
} CipherSuite;

// Supported cipher suites
static const CipherSuite CIPHER_SUITES[] = {
    {0xe051, "ECDHE-SM2-SM4-GCM-SM3", "0xe051"},
    {0xe011, "ECDHE-SM2-SM4-CBC-SM3", "0xe011"},
    {0xe053, "ECC-SM2-SM4-GCM-SM3", "0xe053"},
    {0xe013, "ECC-SM2-SM4-CBC-SM3", "0xe013"},
};

static const int NUM_CIPHER_SUITES = sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]);

// Get cipher suite by ID
const CipherSuite* get_cipher_suite(int id) {
    for (int i = 0; i < NUM_CIPHER_SUITES; i++) {
        if (CIPHER_SUITES[i].id == id) {
            return &CIPHER_SUITES[i];
        }
    }
    return NULL;
}

// Server process function
int run_server(int num_handshakes, int cipher_id) {
    int server_sock, client_sock;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    TLS_CTX ctx;
    TLS_CONNECT conn;
    int ret;
    int handshakes_done = 0;

    // Initialize TLS context
    memset(&ctx, 0, sizeof(ctx));
    if (tls_ctx_init(&ctx, TLS_protocol_tlcp, TLS_server_mode) != 1) {
        fprintf(stderr, "[SERVER] Failed to initialize TLS context\n");
        return -1;
    }

    // Set cipher suite
    if (tls_ctx_set_cipher_suites(&ctx, &cipher_id, 1) != 1) {
        fprintf(stderr, "[SERVER] Failed to set cipher suite\n");
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    // Set server certificates and keys using file paths
    if (tls_ctx_set_tlcp_server_certificate_and_keys(&ctx,
        SERVER_CERT_CHAIN_FILE, SERVER_SIGN_KEY_FILE, KEY_PASSWORD,
        SERVER_ENC_KEY_FILE, KEY_PASSWORD) != 1) {
        fprintf(stderr, "[SERVER] Failed to set server certificates\n");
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
    if (listen(server_sock, 10) < 0) {
        fprintf(stderr, "[SERVER] Failed to listen: %s\n", strerror(errno));
        close(server_sock);
        tls_ctx_cleanup(&ctx);
        return -1;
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

        // Initialize TLS connection
        memset(&conn, 0, sizeof(conn));
        if (tls_init(&conn, &ctx) != 1) {
            fprintf(stderr, "[SERVER] Failed to init TLS connection\n");
            close(client_sock);
            continue;
        }

        tls_set_socket(&conn, client_sock);

        // Perform handshake
        ret = tls_do_handshake(&conn);

        if (ret == 1) {
            handshakes_done++;
            if (handshakes_done % 100 == 0) {
                printf("[SERVER] Progress: %d/%d handshakes\n", handshakes_done, num_handshakes);
            }
        } else {
            fprintf(stderr, "[SERVER] Handshake failed\n");
        }

        // Cleanup
        tls_shutdown(&conn);
        tls_cleanup(&conn);
        close(client_sock);
    }

    close(server_sock);
    tls_ctx_cleanup(&ctx);

    printf("[SERVER] Completed %d handshakes\n", handshakes_done);
    return 0;
}

// Client process function
int run_client(int num_handshakes, int cipher_id) {
    struct sockaddr_in server_addr;
    TLS_CTX ctx;
    test_timer_t timer;
    int handshakes_done = 0;
    int failed = 0;
    const CipherSuite *cs = get_cipher_suite(cipher_id);

    // Give server time to start
    sleep(1);

    // Initialize TLS context
    memset(&ctx, 0, sizeof(ctx));
    if (tls_ctx_init(&ctx, TLS_protocol_tlcp, TLS_client_mode) != 1) {
        fprintf(stderr, "[CLIENT] Failed to initialize TLS context\n");
        return -1;
    }

    // Set cipher suite
    if (tls_ctx_set_cipher_suites(&ctx, &cipher_id, 1) != 1) {
        fprintf(stderr, "[CLIENT] Failed to set cipher suite\n");
        tls_ctx_cleanup(&ctx);
        return -1;
    }

    // Set CA certificates using file path
    if (tls_ctx_set_ca_certificates(&ctx, CA_CERT_FILE, 1) != 1) {
        fprintf(stderr, "[CLIENT] Failed to set CA certificates\n");
        tls_ctx_cleanup(&ctx);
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
        TLS_CONNECT conn;
        int ret;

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

        // Initialize TLS connection
        memset(&conn, 0, sizeof(conn));
        if (tls_init(&conn, &ctx) != 1) {
            fprintf(stderr, "[CLIENT] Failed to init TLS connection\n");
            close(sock);
            failed++;
            continue;
        }

        tls_set_socket(&conn, sock);

        // Perform handshake
        ret = tls_do_handshake(&conn);

        if (ret == 1) {
            handshakes_done++;
        } else {
            failed++;
        }

        // Cleanup
        tls_shutdown(&conn);
        tls_cleanup(&conn);
        close(sock);

        // Progress indicator
        if ((i + 1) % 100 == 0) {
            printf("[CLIENT] Progress: %d/%d handshakes\n", i + 1, num_handshakes);
        }
    }

    // Stop timer
    test_timer_stop(&timer);

    // Cleanup
    tls_ctx_cleanup(&ctx);

    // Calculate and print results
    double elapsed = test_timer_elapsed_seconds(&timer);
    double handshakes_per_sec = handshakes_done / elapsed;
    double avg_latency_ms = (elapsed * 1000.0) / handshakes_done;
    long rss_kb = test_get_current_rss_kb();
    long peak_rss_kb = test_get_peak_rss_kb();

    printf("\n");
    printf("========================================\n");
    printf("TLCP Handshake Performance\n");
    printf("========================================\n");
    printf("Test Name: TLCP Full Handshake\n");
    if (cs) {
        printf("Cipher Suite: %s (%s)\n", cs->name, cs->code);
    } else {
        printf("Cipher Suite: Unknown (0x%04x)\n", cipher_id);
    }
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
    int cipher_id = 0xe051;  // Default: ECDHE-SM2-SM4-GCM-SM3

    if (argc > 1) {
        num_handshakes = atoi(argv[1]);
        if (num_handshakes <= 0) {
            fprintf(stderr, "Invalid number of handshakes: %s\n", argv[1]);
            return 1;
        }
    }

    if (argc > 2) {
        // Accept cipher suite ID in hex format (e.g., 0xe051 or e051)
        if (sscanf(argv[2], "%x", &cipher_id) != 1) {
            fprintf(stderr, "Invalid cipher suite ID: %s\n", argv[2]);
            fprintf(stderr, "Supported cipher suites:\n");
            for (int i = 0; i < NUM_CIPHER_SUITES; i++) {
                fprintf(stderr, "  %s (%s)\n", CIPHER_SUITES[i].name, CIPHER_SUITES[i].code);
            }
            return 1;
        }
        if (!get_cipher_suite(cipher_id)) {
            fprintf(stderr, "Unsupported cipher suite: 0x%04x\n", cipher_id);
            fprintf(stderr, "Supported cipher suites:\n");
            for (int i = 0; i < NUM_CIPHER_SUITES; i++) {
                fprintf(stderr, "  %s (%s)\n", CIPHER_SUITES[i].name, CIPHER_SUITES[i].code);
            }
            return 1;
        }
    }

    printf("==============================================\n");
    printf("  GmSSL TLCP Handshake Performance Test\n");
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
