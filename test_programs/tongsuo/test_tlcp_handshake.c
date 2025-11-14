/*
 * Tongsuo TLCP Handshake Performance Test
 *
 * Tests TLCP handshake performance using Tongsuo (BabaSSL) library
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

#define SERVER_PORT 8445
#define TEST_HANDSHAKES 500
// Use Tongsuo's official test certificates to verify code works
#define CA_CERT_FILE "../../Tongsuo/test/certs/sm2/chain-ca.crt"
#define SERVER_SIGN_CERT_FILE "../../Tongsuo/test/certs/sm2/server_sign.crt"
#define SERVER_SIGN_KEY_FILE "../../Tongsuo/test/certs/sm2/server_sign.key"
#define SERVER_ENC_CERT_FILE "../../Tongsuo/test/certs/sm2/server_enc.crt"
#define SERVER_ENC_KEY_FILE "../../Tongsuo/test/certs/sm2/server_enc.key"
#define CLIENT_SIGN_CERT_FILE "../../Tongsuo/test/certs/sm2/client_sign.crt"
#define CLIENT_SIGN_KEY_FILE "../../Tongsuo/test/certs/sm2/client_sign.key"
#define CLIENT_ENC_CERT_FILE "../../Tongsuo/test/certs/sm2/client_enc.crt"
#define CLIENT_ENC_KEY_FILE "../../Tongsuo/test/certs/sm2/client_enc.key"
#define KEY_PASSWORD ""  // Tongsuo test certs have no password

// Cipher suite mapping structure
typedef struct {
    const char *name;
    const char *code;
} CipherSuite;

// Supported cipher suites
static const CipherSuite CIPHER_SUITES[] = {
    {"ECDHE-SM2-SM4-GCM-SM3", "0xe051"},
    {"ECDHE-SM2-SM4-CBC-SM3", "0xe011"},
    {"ECC-SM2-SM4-GCM-SM3", "0xe053"},
    {"ECC-SM2-SM4-CBC-SM3", "0xe013"},
};

static const int NUM_CIPHER_SUITES = sizeof(CIPHER_SUITES) / sizeof(CIPHER_SUITES[0]);

// Get cipher suite by name
const CipherSuite* get_cipher_suite(const char *name) {
    for (int i = 0; i < NUM_CIPHER_SUITES; i++) {
        if (strcmp(CIPHER_SUITES[i].name, name) == 0) {
            return &CIPHER_SUITES[i];
        }
    }
    return NULL;
}

// Password callback for loading encrypted keys
static int password_callback(char *buf, int size, int rwflag, void *userdata) {
    (void)rwflag;
    (void)userdata;
    strncpy(buf, KEY_PASSWORD, size);
    buf[size - 1] = '\0';
    return strlen(buf);
}

// Server process function
int run_server(int num_handshakes, const char *cipher_name) {
    int server_sock, client_sock;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int ret;
    int handshakes_done = 0;

    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    // Create SSL context with NTLS (TLCP) method
    ctx = SSL_CTX_new(NTLS_server_method());
    if (!ctx) {
        fprintf(stderr, "[SERVER] Failed to create SSL context\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    // Enable NTLS explicitly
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

    // Load signing certificate and key
    if (SSL_CTX_use_sign_certificate_file(ctx, SERVER_SIGN_CERT_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[SERVER] Failed to load signing certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (SSL_CTX_use_sign_PrivateKey_file(ctx, SERVER_SIGN_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[SERVER] Failed to load signing key\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Load encryption certificate and key
    if (SSL_CTX_use_enc_certificate_file(ctx, SERVER_ENC_CERT_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[SERVER] Failed to load encryption certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (SSL_CTX_use_enc_PrivateKey_file(ctx, SERVER_ENC_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[SERVER] Failed to load encryption key\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Verify private keys
    if (!SSL_CTX_check_private_key(ctx)) {
        fprintf(stderr, "[SERVER] Private key check failed\n");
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
    if (listen(server_sock, 10) < 0) {
        fprintf(stderr, "[SERVER] Failed to listen: %s\n", strerror(errno));
        close(server_sock);
        SSL_CTX_free(ctx);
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

        // Create SSL object
        ssl = SSL_new(ctx);
        if (!ssl) {
            fprintf(stderr, "[SERVER] Failed to create SSL object\n");
            close(client_sock);
            continue;
        }

        SSL_set_fd(ssl, client_sock);

        // Perform handshake
        ret = SSL_accept(ssl);
        if (ret == 1) {
            handshakes_done++;
            if (handshakes_done % 100 == 0) {
                printf("[SERVER] Progress: %d/%d handshakes\n", handshakes_done, num_handshakes);
            }
        } else {
            int ssl_err = SSL_get_error(ssl, ret);
            fprintf(stderr, "[SERVER] Handshake failed: SSL error %d, ret=%d\n", ssl_err, ret);
            if (handshakes_done < 2) {  // Print detailed errors for first 2 failures
                ERR_print_errors_fp(stderr);
            }
        }

        // Cleanup
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(client_sock);
    }

    close(server_sock);
    SSL_CTX_free(ctx);

    printf("[SERVER] Completed %d handshakes\n", handshakes_done);
    return 0;
}

// Client process function
int run_client(int num_handshakes, const char *cipher_name) {
    struct sockaddr_in server_addr;
    SSL_CTX *ctx = NULL;
    test_timer_t timer;
    int handshakes_done = 0;
    int failed = 0;
    const CipherSuite *cs = get_cipher_suite(cipher_name);

    // Give server time to start
    sleep(1);

    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    // Create SSL context with NTLS client method
    ctx = SSL_CTX_new(NTLS_client_method());
    if (!ctx) {
        fprintf(stderr, "[CLIENT] Failed to create SSL context\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    // Enable NTLS explicitly
    SSL_CTX_enable_ntls(ctx);

    // Set cipher suite
    if (!SSL_CTX_set_cipher_list(ctx, cipher_name)) {
        fprintf(stderr, "[CLIENT] Failed to set cipher suite: %s\n", cipher_name);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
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
        return -1;
    }

    if (SSL_CTX_use_sign_PrivateKey_file(ctx, CLIENT_SIGN_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[CLIENT] Failed to load client signing key\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Load client encryption certificate and key
    if (SSL_CTX_use_enc_certificate_file(ctx, CLIENT_ENC_CERT_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[CLIENT] Failed to load client encryption certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (SSL_CTX_use_enc_PrivateKey_file(ctx, CLIENT_ENC_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[CLIENT] Failed to load client encryption key\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Load CA certificate to verify server
    if (!SSL_CTX_load_verify_locations(ctx, CA_CERT_FILE, NULL)) {
        fprintf(stderr, "[CLIENT] Failed to load CA certificate\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }

    // Set verification mode to verify server certificate only
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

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
        SSL *ssl;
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

        // Create SSL object
        ssl = SSL_new(ctx);
        if (!ssl) {
            fprintf(stderr, "[CLIENT] Failed to create SSL object\n");
            close(sock);
            failed++;
            continue;
        }

        SSL_set_fd(ssl, sock);

        // Perform handshake
        ret = SSL_connect(ssl);
        if (ret == 1) {
            handshakes_done++;
        } else {
            int ssl_err = SSL_get_error(ssl, ret);
            fprintf(stderr, "[CLIENT] Handshake %d failed: SSL error %d, ret=%d\n", i, ssl_err, ret);
            if (failed < 2) {  // Print detailed errors for first 2 failures
                ERR_print_errors_fp(stderr);
            }
            failed++;
        }

        // Cleanup
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(sock);

        // Progress indicator
        if ((i + 1) % 100 == 0) {
            printf("[CLIENT] Progress: %d/%d handshakes\n", i + 1, num_handshakes);
        }
    }

    // Stop timer
    test_timer_stop(&timer);

    // Cleanup
    SSL_CTX_free(ctx);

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
        printf("Cipher Suite: %s\n", cipher_name);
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
    const char *cipher_name = "ECDHE-SM2-SM4-GCM-SM3";  // Default cipher

    if (argc > 1) {
        num_handshakes = atoi(argv[1]);
        if (num_handshakes <= 0) {
            fprintf(stderr, "Invalid number of handshakes: %s\n", argv[1]);
            return 1;
        }
    }

    if (argc > 2) {
        cipher_name = argv[2];
        if (!get_cipher_suite(cipher_name)) {
            fprintf(stderr, "Unsupported cipher suite: %s\n", cipher_name);
            fprintf(stderr, "Supported cipher suites:\n");
            for (int i = 0; i < NUM_CIPHER_SUITES; i++) {
                fprintf(stderr, "  %s (%s)\n", CIPHER_SUITES[i].name, CIPHER_SUITES[i].code);
            }
            return 1;
        }
    }

    printf("==============================================\n");
    printf("  Tongsuo TLCP Handshake Performance Test\n");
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
        int ret = run_server(num_handshakes, cipher_name);
        exit(ret == 0 ? 0 : 1);
    }

    // Parent process: run client
    int ret = run_client(num_handshakes, cipher_name);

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
