/*
 * Tongsuo 密码算法性能测试
 * 测试 SM4 CBC、SM3、SM2 的性能
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include "../common/test_utils.h"

/* SM4 CBC 加密性能测试 */
int test_sm4_cbc_encrypt_performance(void) {
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char *plaintext = NULL;
    unsigned char *ciphertext = NULL;
    int ciphertext_len, len;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 CBC Encryption");

    /* 分配内存 */
    plaintext = malloc(data_size);
    ciphertext = malloc(data_size + EVP_MAX_BLOCK_LENGTH);
    if (!plaintext || !ciphertext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(plaintext, data_size, 99999);

    /* 创建EVP上下文 */
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        test_print_error(__func__, "EVP_CIPHER_CTX_new failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        unsigned char temp_iv[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));
        EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key, temp_iv);
        EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, data_size);
        EVP_EncryptFinal_ex(ctx, ciphertext + len, &ciphertext_len);
        EVP_CIPHER_CTX_reset(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        unsigned char temp_iv[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));

        if (EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key, temp_iv) != 1 ||
            EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, data_size) != 1 ||
            EVP_EncryptFinal_ex(ctx, ciphertext + len, &ciphertext_len) != 1) {
            test_print_error(__func__, "SM4 encryption failed");
            goto cleanup;
        }
        EVP_CIPHER_CTX_reset(ctx);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    free(plaintext);
    free(ciphertext);
    return ret;
}

/* SM4 CBC 解密性能测试 */
int test_sm4_cbc_decrypt_performance(void) {
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char *ciphertext = NULL;
    unsigned char *plaintext = NULL;
    int plaintext_len, len;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 CBC Decryption");

    /* 分配内存 */
    ciphertext = malloc(data_size + EVP_MAX_BLOCK_LENGTH);
    plaintext = malloc(data_size + EVP_MAX_BLOCK_LENGTH);
    unsigned char *original_plaintext = malloc(data_size);
    if (!ciphertext || !plaintext || !original_plaintext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(original_plaintext, data_size, 99999);

    /* 创建EVP上下文 */
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        test_print_error(__func__, "EVP_CIPHER_CTX_new failed");
        free(original_plaintext);
        goto cleanup;
    }

    /* 先生成有效的密文用于解密测试 */
    int ciphertext_len;
    unsigned char temp_iv[16];
    memcpy(temp_iv, iv, sizeof(temp_iv));
    if (EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key, temp_iv) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext, &len, original_plaintext, data_size) != 1 ||
        EVP_EncryptFinal_ex(ctx, ciphertext + len, &ciphertext_len) != 1) {
        test_print_error(__func__, "Failed to generate ciphertext for test");
        free(original_plaintext);
        goto cleanup;
    }
    ciphertext_len += len;
    free(original_plaintext);
    EVP_CIPHER_CTX_reset(ctx);

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        unsigned char temp_iv2[16];
        memcpy(temp_iv2, iv, sizeof(temp_iv2));
        EVP_DecryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key, temp_iv2);
        EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);
        EVP_DecryptFinal_ex(ctx, plaintext + len, &plaintext_len);
        EVP_CIPHER_CTX_reset(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        unsigned char temp_iv2[16];
        memcpy(temp_iv2, iv, sizeof(temp_iv2));

        if (EVP_DecryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key, temp_iv2) != 1 ||
            EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1 ||
            EVP_DecryptFinal_ex(ctx, plaintext + len, &plaintext_len) != 1) {
            test_print_error(__func__, "SM4 decryption failed");
            goto cleanup;
        }
        EVP_CIPHER_CTX_reset(ctx);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    free(ciphertext);
    free(plaintext);
    return ret;
}

/* SM4 GCM 加密性能测试 */
int test_sm4_gcm_encrypt_performance(void) {
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];  // GCM typically uses 12-byte IV
    unsigned char *plaintext = NULL;
    unsigned char *ciphertext = NULL;
    unsigned char tag[16];  // GCM tag
    int ciphertext_len, len;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 GCM Encryption");

    /* 分配内存 */
    plaintext = malloc(data_size);
    ciphertext = malloc(data_size + EVP_MAX_BLOCK_LENGTH);
    if (!plaintext || !ciphertext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(plaintext, data_size, 99999);

    /* 创建EVP上下文 */
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        test_print_error(__func__, "EVP_CIPHER_CTX_new failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        EVP_EncryptInit_ex(ctx, EVP_sm4_gcm(), NULL, key, iv);
        EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, data_size);
        ciphertext_len = len;
        EVP_EncryptFinal_ex(ctx, ciphertext + len, &len);
        ciphertext_len += len;
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
        EVP_CIPHER_CTX_reset(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (EVP_EncryptInit_ex(ctx, EVP_sm4_gcm(), NULL, key, iv) != 1 ||
            EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, data_size) != 1) {
            test_print_error(__func__, "SM4 GCM encryption failed");
            goto cleanup;
        }
        ciphertext_len = len;
        if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
            test_print_error(__func__, "SM4 GCM encryption finalization failed");
            goto cleanup;
        }
        ciphertext_len += len;
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
        EVP_CIPHER_CTX_reset(ctx);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    free(plaintext);
    free(ciphertext);
    return ret;
}

/* SM4 GCM 解密性能测试 */
int test_sm4_gcm_decrypt_performance(void) {
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char *ciphertext = NULL;
    unsigned char *plaintext = NULL;
    unsigned char tag[16];
    int plaintext_len, len, ciphertext_len;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 GCM Decryption");

    /* 分配内存 */
    ciphertext = malloc(data_size + EVP_MAX_BLOCK_LENGTH);
    plaintext = malloc(data_size + EVP_MAX_BLOCK_LENGTH);
    unsigned char *original_plaintext = malloc(data_size);
    if (!ciphertext || !plaintext || !original_plaintext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(original_plaintext, data_size, 99999);

    /* 创建EVP上下文 */
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        test_print_error(__func__, "EVP_CIPHER_CTX_new failed");
        free(original_plaintext);
        goto cleanup;
    }

    /* 先生成有效的密文和tag用于解密测试 */
    if (EVP_EncryptInit_ex(ctx, EVP_sm4_gcm(), NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext, &len, original_plaintext, data_size) != 1) {
        test_print_error(__func__, "Failed to generate ciphertext for test");
        free(original_plaintext);
        goto cleanup;
    }
    ciphertext_len = len;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
        test_print_error(__func__, "Failed to finalize ciphertext generation");
        free(original_plaintext);
        goto cleanup;
    }
    ciphertext_len += len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    free(original_plaintext);
    EVP_CIPHER_CTX_reset(ctx);

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        EVP_DecryptInit_ex(ctx, EVP_sm4_gcm(), NULL, key, iv);
        EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
        EVP_DecryptFinal_ex(ctx, plaintext + len, &plaintext_len);
        EVP_CIPHER_CTX_reset(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (EVP_DecryptInit_ex(ctx, EVP_sm4_gcm(), NULL, key, iv) != 1 ||
            EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1) {
            test_print_error(__func__, "SM4 GCM decryption failed");
            goto cleanup;
        }
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
        if (EVP_DecryptFinal_ex(ctx, plaintext + len, &plaintext_len) != 1) {
            test_print_error(__func__, "SM4 GCM decryption finalization failed");
            goto cleanup;
        }
        EVP_CIPHER_CTX_reset(ctx);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    free(ciphertext);
    free(plaintext);
    return ret;
}

/* SM3 哈希性能测试 */
int test_sm3_hash_performance(void) {
    EVP_MD_CTX *ctx = NULL;
    unsigned char *data = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len;
    size_t data_size = SM3_TEST_DATA_SIZE;
    int iterations = SM3_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM3 Hash");

    /* 分配内存 */
    data = malloc(data_size);
    if (!data) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(data, data_size, 88888);

    /* 创建EVP上下文 */
    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        test_print_error(__func__, "EVP_MD_CTX_new failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        EVP_DigestInit_ex(ctx, EVP_sm3(), NULL);
        EVP_DigestUpdate(ctx, data, data_size);
        EVP_DigestFinal_ex(ctx, digest, &digest_len);
        EVP_MD_CTX_reset(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (EVP_DigestInit_ex(ctx, EVP_sm3(), NULL) != 1 ||
            EVP_DigestUpdate(ctx, data, data_size) != 1 ||
            EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1) {
            test_print_error(__func__, "SM3 hash failed");
            goto cleanup;
        }
        EVP_MD_CTX_reset(ctx);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    if (ctx) EVP_MD_CTX_free(ctx);
    free(data);
    return ret;
}

/* SM2 签名性能测试 */
int test_sm2_sign_performance(void) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char msg[SM2_TEST_MSG_SIZE];
    unsigned char *sig = NULL;
    size_t siglen;
    int iterations = SM2_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM2 Sign");

    /* 生成SM2密钥对 */
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2, NULL);
    if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        test_print_error(__func__, "SM2 key generation failed");
        goto cleanup;
    }
    EVP_PKEY_CTX_free(pctx);
    pctx = NULL;

    /* 生成测试消息 */
    test_generate_random_data(msg, sizeof(msg), 77777);

    /* 分配签名缓冲区 */
    sig = malloc(256);
    if (!sig) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 创建签名上下文 */
    mctx = EVP_MD_CTX_new();
    if (!mctx) {
        test_print_error(__func__, "EVP_MD_CTX_new failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        siglen = 256;
        EVP_DigestSignInit(mctx, NULL, EVP_sm3(), NULL, pkey);
        EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg));
        EVP_MD_CTX_reset(mctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        siglen = 256;
        if (EVP_DigestSignInit(mctx, NULL, EVP_sm3(), NULL, pkey) != 1 ||
            EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg)) != 1) {
            test_print_error(__func__, "SM2 sign failed");
            goto cleanup;
        }
        EVP_MD_CTX_reset(mctx);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.iterations = iterations;
    result.ops_per_second = test_calculate_ops_per_second(
        iterations, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    if (mctx) EVP_MD_CTX_free(mctx);
    if (pctx) EVP_PKEY_CTX_free(pctx);
    if (pkey) EVP_PKEY_free(pkey);
    free(sig);
    return ret;
}

/* SM2 验签性能测试 */
int test_sm2_verify_performance(void) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_MD_CTX *sign_ctx = NULL;
    EVP_MD_CTX *verify_ctx = NULL;
    unsigned char msg[SM2_TEST_MSG_SIZE];
    unsigned char *sig = NULL;
    size_t siglen;
    int iterations = SM2_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM2 Verify");

    /* 生成SM2密钥对 */
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2, NULL);
    if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        test_print_error(__func__, "SM2 key generation failed");
        goto cleanup;
    }
    EVP_PKEY_CTX_free(pctx);
    pctx = NULL;

    /* 生成测试消息 */
    test_generate_random_data(msg, sizeof(msg), 77777);

    /* 分配签名缓冲区 */
    sig = malloc(256);
    if (!sig) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成签名 */
    sign_ctx = EVP_MD_CTX_new();
    siglen = 256;
    if (!sign_ctx ||
        EVP_DigestSignInit(sign_ctx, NULL, EVP_sm3(), NULL, pkey) != 1 ||
        EVP_DigestSign(sign_ctx, sig, &siglen, msg, sizeof(msg)) != 1) {
        test_print_error(__func__, "Failed to generate signature");
        goto cleanup;
    }

    /* 创建验签上下文 */
    verify_ctx = EVP_MD_CTX_new();
    if (!verify_ctx) {
        test_print_error(__func__, "EVP_MD_CTX_new failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        EVP_DigestVerifyInit(verify_ctx, NULL, EVP_sm3(), NULL, pkey);
        EVP_DigestVerify(verify_ctx, sig, siglen, msg, sizeof(msg));
        EVP_MD_CTX_reset(verify_ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (EVP_DigestVerifyInit(verify_ctx, NULL, EVP_sm3(), NULL, pkey) != 1 ||
            EVP_DigestVerify(verify_ctx, sig, siglen, msg, sizeof(msg)) != 1) {
            test_print_error(__func__, "SM2 verify failed");
            goto cleanup;
        }
        EVP_MD_CTX_reset(verify_ctx);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.iterations = iterations;
    result.ops_per_second = test_calculate_ops_per_second(
        iterations, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    if (verify_ctx) EVP_MD_CTX_free(verify_ctx);
    if (sign_ctx) EVP_MD_CTX_free(sign_ctx);
    if (pctx) EVP_PKEY_CTX_free(pctx);
    if (pkey) EVP_PKEY_free(pkey);
    free(sig);
    return ret;
}

/* 主函数 */
int main(int argc, char *argv[]) {
    (void)argc;
    (void)argv;
    int ret = 0;

    printf("\n");
    printf("==============================================\n");
    printf("  Tongsuo Crypto Algorithm Performance Test\n");
    printf("==============================================\n");
    printf("\n");

    /* SM4 测试 */
    if (test_sm4_cbc_encrypt_performance() != 0) {
        fprintf(stderr, "SM4 CBC encryption test failed\n");
        ret = -1;
    }

    if (test_sm4_cbc_decrypt_performance() != 0) {
        fprintf(stderr, "SM4 CBC decryption test failed\n");
        ret = -1;
    }

    if (test_sm4_gcm_encrypt_performance() != 0) {
        fprintf(stderr, "SM4 GCM encryption test failed\n");
        ret = -1;
    }

    if (test_sm4_gcm_decrypt_performance() != 0) {
        fprintf(stderr, "SM4 GCM decryption test failed\n");
        ret = -1;
    }

    /* SM3 测试 */
    if (test_sm3_hash_performance() != 0) {
        fprintf(stderr, "SM3 hash test failed\n");
        ret = -1;
    }

    /* SM2 测试 */
    if (test_sm2_sign_performance() != 0) {
        fprintf(stderr, "SM2 sign test failed\n");
        ret = -1;
    }

    if (test_sm2_verify_performance() != 0) {
        fprintf(stderr, "SM2 verify test failed\n");
        ret = -1;
    }

    printf("\n");
    printf("==============================================\n");
    printf("  All tests completed\n");
    printf("==============================================\n");
    printf("\n");

    return ret;
}
