/*
 * GmSSL 密码算法性能测试
 * 测试 SM4 CBC、SM3、SM2 的性能
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmssl/sm2.h>
#include <gmssl/sm3.h>
#include <gmssl/sm4.h>
#include <gmssl/rand.h>
#include <gmssl/error.h>
#include "../common/test_utils.h"

/* SM4 CBC 加密性能测试 */
int test_sm4_cbc_encrypt_performance(void) {
    SM4_KEY sm4_key;
    uint8_t key[SM4_KEY_SIZE];
    uint8_t iv[SM4_BLOCK_SIZE];
    uint8_t *plaintext = NULL;
    uint8_t *ciphertext = NULL;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    /* 初始化测试结果 */
    test_result_init(&result, "SM4 CBC Encryption");

    /* 分配内存 */
    plaintext = malloc(data_size);
    ciphertext = malloc(data_size);
    if (!plaintext || !ciphertext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, SM4_KEY_SIZE, 12345);
    test_generate_random_data(iv, SM4_BLOCK_SIZE, 54321);
    test_generate_random_data(plaintext, data_size, 99999);

    /* 设置密钥 */
    sm4_set_encrypt_key(&sm4_key, key);

    /* 记录初始内存 */
    result.rss_kb = test_get_current_rss_kb();

    /* 开始测试 */
    test_print_start(result.test_name);

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        uint8_t temp_iv[SM4_BLOCK_SIZE];
        memcpy(temp_iv, iv, SM4_BLOCK_SIZE);
        sm4_cbc_encrypt_blocks(&sm4_key, temp_iv, plaintext,
                               data_size / SM4_BLOCK_SIZE, ciphertext);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        uint8_t temp_iv[SM4_BLOCK_SIZE];
        memcpy(temp_iv, iv, SM4_BLOCK_SIZE);
        sm4_cbc_encrypt_blocks(&sm4_key, temp_iv, plaintext,
                               data_size / SM4_BLOCK_SIZE, ciphertext);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = (size_t)data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    free(plaintext);
    free(ciphertext);
    return ret;
}

/* SM4 CBC 解密性能测试 */
int test_sm4_cbc_decrypt_performance(void) {
    SM4_KEY sm4_key;
    uint8_t key[SM4_KEY_SIZE];
    uint8_t iv[SM4_BLOCK_SIZE];
    uint8_t *ciphertext = NULL;
    uint8_t *plaintext = NULL;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    /* 初始化测试结果 */
    test_result_init(&result, "SM4 CBC Decryption");

    /* 分配内存 */
    ciphertext = malloc(data_size);
    plaintext = malloc(data_size);
    if (!ciphertext || !plaintext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, SM4_KEY_SIZE, 12345);
    test_generate_random_data(iv, SM4_BLOCK_SIZE, 54321);
    test_generate_random_data(ciphertext, data_size, 99999);

    /* 设置密钥 */
    sm4_set_decrypt_key(&sm4_key, key);

    /* 记录初始内存 */
    result.rss_kb = test_get_current_rss_kb();

    /* 开始测试 */
    test_print_start(result.test_name);

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        uint8_t temp_iv[SM4_BLOCK_SIZE];
        memcpy(temp_iv, iv, SM4_BLOCK_SIZE);
        sm4_cbc_decrypt_blocks(&sm4_key, temp_iv, ciphertext,
                               data_size / SM4_BLOCK_SIZE, plaintext);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        uint8_t temp_iv[SM4_BLOCK_SIZE];
        memcpy(temp_iv, iv, SM4_BLOCK_SIZE);
        sm4_cbc_decrypt_blocks(&sm4_key, temp_iv, ciphertext,
                               data_size / SM4_BLOCK_SIZE, plaintext);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = (size_t)data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    free(ciphertext);
    free(plaintext);
    return ret;
}

/* SM4 GCM 加密性能测试 */
int test_sm4_gcm_encrypt_performance(void) {
    SM4_KEY sm4_key;
    uint8_t key[SM4_KEY_SIZE];
    uint8_t iv[SM4_GCM_DEFAULT_IV_SIZE];
    uint8_t *plaintext = NULL;
    uint8_t *ciphertext = NULL;
    uint8_t tag[SM4_GCM_DEFAULT_TAG_SIZE];
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    /* 初始化测试结果 */
    test_result_init(&result, "SM4 GCM Encryption");

    /* 分配内存 */
    plaintext = malloc(data_size);
    ciphertext = malloc(data_size + SM4_GCM_DEFAULT_TAG_SIZE);
    if (!plaintext || !ciphertext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, SM4_KEY_SIZE, 12345);
    test_generate_random_data(iv, SM4_GCM_DEFAULT_IV_SIZE, 54321);
    test_generate_random_data(plaintext, data_size, 99999);

    /* 设置密钥 */
    sm4_set_encrypt_key(&sm4_key, key);

    /* 记录初始内存 */
    result.rss_kb = test_get_current_rss_kb();

    /* 开始测试 */
    test_print_start(result.test_name);

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        sm4_gcm_encrypt(&sm4_key, iv, SM4_GCM_DEFAULT_IV_SIZE,
                       NULL, 0, plaintext, data_size,
                       ciphertext, SM4_GCM_DEFAULT_TAG_SIZE, tag);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        sm4_gcm_encrypt(&sm4_key, iv, SM4_GCM_DEFAULT_IV_SIZE,
                       NULL, 0, plaintext, data_size,
                       ciphertext, SM4_GCM_DEFAULT_TAG_SIZE, tag);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = (size_t)data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    free(plaintext);
    free(ciphertext);
    return ret;
}

/* SM4 GCM 解密性能测试 */
int test_sm4_gcm_decrypt_performance(void) {
    SM4_KEY sm4_key;
    uint8_t key[SM4_KEY_SIZE];
    uint8_t iv[SM4_GCM_DEFAULT_IV_SIZE];
    uint8_t *ciphertext = NULL;
    uint8_t *plaintext = NULL;
    uint8_t tag[SM4_GCM_DEFAULT_TAG_SIZE];
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    /* 初始化测试结果 */
    test_result_init(&result, "SM4 GCM Decryption");

    /* 分配内存 */
    ciphertext = malloc(data_size + SM4_GCM_DEFAULT_TAG_SIZE);
    plaintext = malloc(data_size);
    if (!ciphertext || !plaintext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, SM4_KEY_SIZE, 12345);
    test_generate_random_data(iv, SM4_GCM_DEFAULT_IV_SIZE, 54321);

    /* 生成有效的密文和tag用于解密测试 */
    uint8_t *test_plaintext = malloc(data_size);
    if (!test_plaintext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }
    test_generate_random_data(test_plaintext, data_size, 99999);

    sm4_set_encrypt_key(&sm4_key, key);
    sm4_gcm_encrypt(&sm4_key, iv, SM4_GCM_DEFAULT_IV_SIZE,
                   NULL, 0, test_plaintext, data_size,
                   ciphertext, SM4_GCM_DEFAULT_TAG_SIZE, tag);
    free(test_plaintext);

    /* 设置解密密钥 */
    sm4_set_decrypt_key(&sm4_key, key);

    /* 记录初始内存 */
    result.rss_kb = test_get_current_rss_kb();

    /* 开始测试 */
    test_print_start(result.test_name);

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        sm4_gcm_decrypt(&sm4_key, iv, SM4_GCM_DEFAULT_IV_SIZE,
                       NULL, 0, ciphertext, data_size,
                       tag, SM4_GCM_DEFAULT_TAG_SIZE, plaintext);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        sm4_gcm_decrypt(&sm4_key, iv, SM4_GCM_DEFAULT_IV_SIZE,
                       NULL, 0, ciphertext, data_size,
                       tag, SM4_GCM_DEFAULT_TAG_SIZE, plaintext);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = (size_t)data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    free(ciphertext);
    free(plaintext);
    return ret;
}

/* SM3 哈希性能测试 */
int test_sm3_hash_performance(void) {
    SM3_CTX ctx;
    uint8_t *data = NULL;
    uint8_t digest[SM3_DIGEST_SIZE];
    size_t data_size = SM3_TEST_DATA_SIZE;
    int iterations = SM3_TEST_ITERATIONS;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    /* 初始化测试结果 */
    test_result_init(&result, "SM3 Hash");

    /* 分配内存 */
    data = malloc(data_size);
    if (!data) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(data, data_size, 88888);

    /* 记录初始内存 */
    result.rss_kb = test_get_current_rss_kb();

    /* 开始测试 */
    test_print_start(result.test_name);

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        sm3_init(&ctx);
        sm3_update(&ctx, data, data_size);
        sm3_finish(&ctx, digest);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        sm3_init(&ctx);
        sm3_update(&ctx, data, data_size);
        sm3_finish(&ctx, digest);
    }
    test_timer_stop(&timer);

    /* 计算结果 */
    result.elapsed_seconds = test_timer_elapsed_seconds(&timer);
    result.data_size = (size_t)data_size * iterations;
    result.iterations = iterations;
    result.throughput_mbps = test_calculate_throughput_mbps(
        result.data_size, result.elapsed_seconds);
    result.peak_rss_kb = test_get_peak_rss_kb();

    /* 输出结果 */
    test_print_result(&result);
    test_print_end();

    ret = 0;

cleanup:
    free(data);
    return ret;
}

/* SM2 签名性能测试 */
int test_sm2_sign_performance(void) {
    SM2_KEY sm2_key;
    SM2_SIGN_CTX sign_ctx;
    uint8_t msg[SM2_TEST_MSG_SIZE];
    uint8_t sig[SM2_MAX_SIGNATURE_SIZE];
    size_t siglen;
    int iterations = SM2_TEST_ITERATIONS;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    /* 初始化测试结果 */
    test_result_init(&result, "SM2 Sign");

    /* 生成密钥对 */
    if (sm2_key_generate(&sm2_key) != 1) {
        test_print_error(__func__, "SM2 key generation failed");
        return TEST_ERROR_KEY_GEN;
    }

    /* 生成测试消息 */
    test_generate_random_data(msg, sizeof(msg), 77777);

    /* 记录初始内存 */
    result.rss_kb = test_get_current_rss_kb();

    /* 开始测试 */
    test_print_start(result.test_name);

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        if (sm2_sign_init(&sign_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1 ||
            sm2_sign_update(&sign_ctx, msg, sizeof(msg)) != 1 ||
            sm2_sign_finish(&sign_ctx, sig, &siglen) != 1) {
            test_print_error(__func__, "SM2 sign warmup failed");
            return TEST_ERROR_SIGN;
        }
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (sm2_sign_init(&sign_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1 ||
            sm2_sign_update(&sign_ctx, msg, sizeof(msg)) != 1 ||
            sm2_sign_finish(&sign_ctx, sig, &siglen) != 1) {
            test_print_error(__func__, "SM2 sign failed");
            return TEST_ERROR_SIGN;
        }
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

    return 0;
}

/* SM2 验签性能测试 */
int test_sm2_verify_performance(void) {
    SM2_KEY sm2_key;
    SM2_SIGN_CTX sign_ctx;
    SM2_VERIFY_CTX verify_ctx;
    uint8_t msg[SM2_TEST_MSG_SIZE];
    uint8_t sig[SM2_MAX_SIGNATURE_SIZE];
    size_t siglen;
    int iterations = SM2_TEST_ITERATIONS;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    /* 初始化测试结果 */
    test_result_init(&result, "SM2 Verify");

    /* 生成密钥对 */
    if (sm2_key_generate(&sm2_key) != 1) {
        test_print_error(__func__, "SM2 key generation failed");
        return TEST_ERROR_KEY_GEN;
    }

    /* 生成测试消息和签名 */
    test_generate_random_data(msg, sizeof(msg), 77777);

    if (sm2_sign_init(&sign_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1 ||
        sm2_sign_update(&sign_ctx, msg, sizeof(msg)) != 1 ||
        sm2_sign_finish(&sign_ctx, sig, &siglen) != 1) {
        test_print_error(__func__, "Failed to generate signature");
        return TEST_ERROR_SIGN;
    }

    /* 记录初始内存 */
    result.rss_kb = test_get_current_rss_kb();

    /* 开始测试 */
    test_print_start(result.test_name);

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        if (sm2_verify_init(&verify_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1 ||
            sm2_verify_update(&verify_ctx, msg, sizeof(msg)) != 1 ||
            sm2_verify_finish(&verify_ctx, sig, siglen) != 1) {
            test_print_error(__func__, "SM2 verify warmup failed");
            return TEST_ERROR_VERIFY;
        }
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (sm2_verify_init(&verify_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1 ||
            sm2_verify_update(&verify_ctx, msg, sizeof(msg)) != 1 ||
            sm2_verify_finish(&verify_ctx, sig, siglen) != 1) {
            test_print_error(__func__, "SM2 verify failed");
            return TEST_ERROR_VERIFY;
        }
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

    return 0;
}

/* 主函数 */
int main(int argc, char *argv[]) {
    int ret = 0;

    printf("\n");
    printf("==============================================\n");
    printf("  GmSSL Crypto Algorithm Performance Test\n");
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
