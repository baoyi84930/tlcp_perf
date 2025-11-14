/*
 * OpenHiTLS 密码算法性能测试
 * 测试 SM4 CBC、SM3、SM2 的性能
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto/crypt_eal_init.h"
#include "crypto/crypt_eal_cipher.h"
#include "crypto/crypt_eal_md.h"
#include "crypto/crypt_eal_pkey.h"
#include "crypto/crypt_errno.h"
#include "../common/test_utils.h"

/* SM4 CBC 加密性能测试 */
int test_sm4_cbc_encrypt_performance(void) {
    CRYPT_EAL_CipherCtx *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char *plaintext = NULL;
    unsigned char *ciphertext = NULL;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    uint32_t ciphertext_len;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 CBC Encryption");

    /* 初始化密码库 */
    if (CRYPT_EAL_Init(0) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_Init failed");
        return TEST_ERROR_INIT;
    }

    /* 分配内存 */
    plaintext = malloc(data_size);
    ciphertext = malloc(data_size + 32);
    if (!plaintext || !ciphertext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(plaintext, data_size, 99999);

    /* 创建SM4 CBC上下文 */
    ctx = CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_SM4_CBC);
    if (ctx == NULL) {
        test_print_error(__func__, "CRYPT_EAL_CipherNewCtx failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        unsigned char temp_iv[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));

        CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), true);
        ciphertext_len = data_size + 32;
        CRYPT_EAL_CipherUpdate(ctx, plaintext, data_size, ciphertext, &ciphertext_len);
        CRYPT_EAL_CipherFinal(ctx, ciphertext + ciphertext_len, &ciphertext_len);
        CRYPT_EAL_CipherDeinit(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        unsigned char temp_iv[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));

        if (CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), true) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherInit failed");
            goto cleanup;
        }

        ciphertext_len = data_size + 32;
        if (CRYPT_EAL_CipherUpdate(ctx, plaintext, data_size, ciphertext, &ciphertext_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherUpdate failed");
            goto cleanup;
        }

        uint32_t final_len = 32;
        if (CRYPT_EAL_CipherFinal(ctx, ciphertext + ciphertext_len, &final_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherFinal failed");
            goto cleanup;
        }

        CRYPT_EAL_CipherDeinit(ctx);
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
    if (ctx) CRYPT_EAL_CipherFreeCtx(ctx);
    free(plaintext);
    free(ciphertext);
    CRYPT_EAL_Cleanup(0);
    return ret;
}

/* SM4 CBC 解密性能测试 */
int test_sm4_cbc_decrypt_performance(void) {
    CRYPT_EAL_CipherCtx *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char *ciphertext = NULL;
    unsigned char *plaintext = NULL;
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    uint32_t plaintext_len;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 CBC Decryption");

    /* 初始化密码库 */
    if (CRYPT_EAL_Init(0) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_Init failed");
        return TEST_ERROR_INIT;
    }

    /* 分配内存 */
    ciphertext = malloc(data_size);
    plaintext = malloc(data_size + 32);
    if (!ciphertext || !plaintext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(ciphertext, data_size, 99999);

    /* 创建SM4 CBC上下文 */
    ctx = CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_SM4_CBC);
    if (ctx == NULL) {
        test_print_error(__func__, "CRYPT_EAL_CipherNewCtx failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        unsigned char temp_iv[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));

        CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), false);
        plaintext_len = data_size + 32;
        CRYPT_EAL_CipherUpdate(ctx, ciphertext, data_size, plaintext, &plaintext_len);
        CRYPT_EAL_CipherDeinit(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        unsigned char temp_iv[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));

        if (CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), false) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherInit failed");
            goto cleanup;
        }

        plaintext_len = data_size + 32;
        if (CRYPT_EAL_CipherUpdate(ctx, ciphertext, data_size, plaintext, &plaintext_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherUpdate failed");
            goto cleanup;
        }

        CRYPT_EAL_CipherDeinit(ctx);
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
    if (ctx) CRYPT_EAL_CipherFreeCtx(ctx);
    free(ciphertext);
    free(plaintext);
    CRYPT_EAL_Cleanup(0);
    return ret;
}

/* SM4 GCM 加密性能测试 */
int test_sm4_gcm_encrypt_performance(void) {
    CRYPT_EAL_CipherCtx *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];  // GCM uses 12-byte IV
    unsigned char *plaintext = NULL;
    unsigned char *ciphertext = NULL;
    unsigned char tag[16];  // 16-byte authentication tag
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    uint32_t ciphertext_len;
    uint32_t tag_len = 16;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 GCM Encryption");

    /* 初始化密码库 */
    if (CRYPT_EAL_Init(0) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_Init failed");
        return TEST_ERROR_INIT;
    }

    /* 分配内存 */
    plaintext = malloc(data_size);
    ciphertext = malloc(data_size + 32);
    if (!plaintext || !ciphertext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(plaintext, data_size, 99999);

    /* 创建SM4 GCM上下文 */
    ctx = CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_SM4_GCM);
    if (ctx == NULL) {
        test_print_error(__func__, "CRYPT_EAL_CipherNewCtx failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        unsigned char temp_iv[12];
        memcpy(temp_iv, iv, sizeof(temp_iv));

        CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), true);
        CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tag_len, sizeof(tag_len));
        ciphertext_len = data_size + 32;
        CRYPT_EAL_CipherUpdate(ctx, plaintext, data_size, ciphertext, &ciphertext_len);
        CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, tag, tag_len);
        CRYPT_EAL_CipherDeinit(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        unsigned char temp_iv[12];
        memcpy(temp_iv, iv, sizeof(temp_iv));

        if (CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), true) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherInit failed");
            goto cleanup;
        }

        if (CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tag_len, sizeof(tag_len)) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherCtrl SET_TAGLEN failed");
            goto cleanup;
        }

        ciphertext_len = data_size + 32;
        if (CRYPT_EAL_CipherUpdate(ctx, plaintext, data_size, ciphertext, &ciphertext_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherUpdate failed");
            goto cleanup;
        }

        if (CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, tag, tag_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherCtrl GET_TAG failed");
            goto cleanup;
        }

        CRYPT_EAL_CipherDeinit(ctx);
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
    if (ctx) CRYPT_EAL_CipherFreeCtx(ctx);
    free(plaintext);
    free(ciphertext);
    CRYPT_EAL_Cleanup(0);
    return ret;
}

/* SM4 GCM 解密性能测试 */
int test_sm4_gcm_decrypt_performance(void) {
    CRYPT_EAL_CipherCtx *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];  // GCM uses 12-byte IV
    unsigned char *ciphertext = NULL;
    unsigned char *plaintext = NULL;
    unsigned char *original_plaintext = NULL;
    unsigned char tag[16];  // 16-byte authentication tag
    size_t data_size = SM4_TEST_DATA_SIZE;
    int iterations = SM4_TEST_ITERATIONS;
    uint32_t ciphertext_len;
    uint32_t plaintext_len;
    uint32_t tag_len = 16;

    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM4 GCM Decryption");

    /* 初始化密码库 */
    if (CRYPT_EAL_Init(0) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_Init failed");
        return TEST_ERROR_INIT;
    }

    /* 分配内存 */
    original_plaintext = malloc(data_size);
    ciphertext = malloc(data_size + 32);
    plaintext = malloc(data_size + 32);
    if (!original_plaintext || !ciphertext || !plaintext) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(key, sizeof(key), 12345);
    test_generate_random_data(iv, sizeof(iv), 54321);
    test_generate_random_data(original_plaintext, data_size, 99999);

    /* 创建SM4 GCM上下文 */
    ctx = CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_SM4_GCM);
    if (ctx == NULL) {
        test_print_error(__func__, "CRYPT_EAL_CipherNewCtx failed");
        goto cleanup;
    }

    /* 生成有效的密文和tag用于解密测试 */
    if (CRYPT_EAL_CipherInit(ctx, key, sizeof(key), iv, sizeof(iv), true) != CRYPT_SUCCESS) {
        test_print_error(__func__, "Failed to generate ciphertext for decryption test");
        goto cleanup;
    }
    if (CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tag_len, sizeof(tag_len)) != CRYPT_SUCCESS) {
        test_print_error(__func__, "Failed to set tag length");
        goto cleanup;
    }
    ciphertext_len = data_size + 32;
    if (CRYPT_EAL_CipherUpdate(ctx, original_plaintext, data_size, ciphertext, &ciphertext_len) != CRYPT_SUCCESS) {
        test_print_error(__func__, "Failed to update encryption");
        goto cleanup;
    }
    if (CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, tag, tag_len) != CRYPT_SUCCESS) {
        test_print_error(__func__, "Failed to get tag");
        goto cleanup;
    }
    CRYPT_EAL_CipherDeinit(ctx);
    free(original_plaintext);
    original_plaintext = NULL;

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        unsigned char temp_iv[12];
        unsigned char temp_tag[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));
        memcpy(temp_tag, tag, sizeof(temp_tag));

        CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), false);
        CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tag_len, sizeof(tag_len));
        plaintext_len = data_size + 32;
        CRYPT_EAL_CipherUpdate(ctx, ciphertext, ciphertext_len, plaintext, &plaintext_len);
        CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, temp_tag, tag_len);
        CRYPT_EAL_CipherDeinit(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        unsigned char temp_iv[12];
        unsigned char temp_tag[16];
        memcpy(temp_iv, iv, sizeof(temp_iv));
        memcpy(temp_tag, tag, sizeof(temp_tag));

        if (CRYPT_EAL_CipherInit(ctx, key, sizeof(key), temp_iv, sizeof(temp_iv), false) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherInit failed");
            goto cleanup;
        }

        if (CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tag_len, sizeof(tag_len)) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherCtrl SET_TAGLEN failed");
            goto cleanup;
        }

        plaintext_len = data_size + 32;
        if (CRYPT_EAL_CipherUpdate(ctx, ciphertext, ciphertext_len, plaintext, &plaintext_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherUpdate failed");
            goto cleanup;
        }

        if (CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, temp_tag, tag_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_CipherCtrl GET_TAG failed");
            goto cleanup;
        }

        CRYPT_EAL_CipherDeinit(ctx);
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
    if (ctx) CRYPT_EAL_CipherFreeCtx(ctx);
    free(original_plaintext);
    free(ciphertext);
    free(plaintext);
    CRYPT_EAL_Cleanup(0);
    return ret;
}

/* SM3 哈希性能测试 */
int test_sm3_hash_performance(void) {
    CRYPT_EAL_MdCTX *ctx = NULL;
    unsigned char *data = NULL;
    unsigned char digest[32];
    uint32_t digest_len;
    size_t data_size = SM3_TEST_DATA_SIZE;
    int iterations = SM3_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;
    int ret = -1;

    test_result_init(&result, "SM3 Hash");

    /* 初始化密码库 */
    if (CRYPT_EAL_Init(0) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_Init failed");
        return TEST_ERROR_INIT;
    }

    /* 分配内存 */
    data = malloc(data_size);
    if (!data) {
        test_print_error(__func__, "Memory allocation failed");
        goto cleanup;
    }

    /* 生成测试数据 */
    test_generate_random_data(data, data_size, 88888);

    /* 创建SM3上下文 */
    ctx = CRYPT_EAL_MdNewCtx(CRYPT_MD_SM3);
    if (ctx == NULL) {
        test_print_error(__func__, "CRYPT_EAL_MdNewCtx failed");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        CRYPT_EAL_MdInit(ctx);
        CRYPT_EAL_MdUpdate(ctx, data, data_size);
        digest_len = sizeof(digest);
        CRYPT_EAL_MdFinal(ctx, digest, &digest_len);
        CRYPT_EAL_MdDeinit(ctx);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (CRYPT_EAL_MdInit(ctx) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(ctx, data, data_size) != CRYPT_SUCCESS) {
            test_print_error(__func__, "SM3 hash failed");
            goto cleanup;
        }

        digest_len = sizeof(digest);
        if (CRYPT_EAL_MdFinal(ctx, digest, &digest_len) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_MdFinal failed");
            goto cleanup;
        }

        CRYPT_EAL_MdDeinit(ctx);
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
    if (ctx) CRYPT_EAL_MdFreeCtx(ctx);
    free(data);
    CRYPT_EAL_Cleanup(0);
    return ret;
}

/* SM2 签名性能测试 */
int test_sm2_sign_performance(void) {
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    unsigned char msg[SM2_TEST_MSG_SIZE];
    unsigned char sig[256];
    uint32_t siglen;
    int iterations = SM2_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;

    test_result_init(&result, "SM2 Sign");

    /* 初始化密码库 - 使用CRYPT_EAL_INIT_ALL以包含随机数生成器 */
    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_Init failed");
        return TEST_ERROR_INIT;
    }

    /* 生成SM2密钥对 */
    pkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2);
    if (pkey == NULL) {
        test_print_error(__func__, "CRYPT_EAL_PkeyNewCtx failed");
        goto cleanup;
    }

    if (CRYPT_EAL_PkeyGen(pkey) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_PkeyGen failed");
        goto cleanup;
    }

    /* 生成测试消息 */
    test_generate_random_data(msg, sizeof(msg), 77777);

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        siglen = sizeof(sig);
        CRYPT_EAL_PkeySign(pkey, CRYPT_MD_SM3, msg, sizeof(msg), sig, &siglen);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        siglen = sizeof(sig);
        if (CRYPT_EAL_PkeySign(pkey, CRYPT_MD_SM3, msg, sizeof(msg), sig, &siglen) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_PkeySign failed");
            goto cleanup;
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

cleanup:
    if (pkey) CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_Cleanup(0);
    return 0;
}

/* SM2 验签性能测试 */
int test_sm2_verify_performance(void) {
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    unsigned char msg[SM2_TEST_MSG_SIZE];
    unsigned char sig[256];
    uint32_t siglen;
    int iterations = SM2_TEST_ITERATIONS;
    test_timer_t timer;
    test_result_t result;

    test_result_init(&result, "SM2 Verify");

    /* 初始化密码库 - 使用CRYPT_EAL_INIT_ALL以包含随机数生成器 */
    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_Init failed");
        return TEST_ERROR_INIT;
    }

    /* 生成SM2密钥对 */
    pkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2);
    if (pkey == NULL) {
        test_print_error(__func__, "CRYPT_EAL_PkeyNewCtx failed");
        goto cleanup;
    }

    if (CRYPT_EAL_PkeyGen(pkey) != CRYPT_SUCCESS) {
        test_print_error(__func__, "CRYPT_EAL_PkeyGen failed");
        goto cleanup;
    }

    /* 生成测试消息和签名 */
    test_generate_random_data(msg, sizeof(msg), 77777);
    siglen = sizeof(sig);
    if (CRYPT_EAL_PkeySign(pkey, CRYPT_MD_SM3, msg, sizeof(msg), sig, &siglen) != CRYPT_SUCCESS) {
        test_print_error(__func__, "Failed to generate signature");
        goto cleanup;
    }

    /* 开始测试 */
    test_print_start(result.test_name);
    result.rss_kb = test_get_current_rss_kb();

    /* 预热 */
    for (int i = 0; i < 10; i++) {
        CRYPT_EAL_PkeyVerify(pkey, CRYPT_MD_SM3, msg, sizeof(msg), sig, siglen);
    }

    /* 正式测试 */
    test_timer_start(&timer);
    for (int i = 0; i < iterations; i++) {
        if (CRYPT_EAL_PkeyVerify(pkey, CRYPT_MD_SM3, msg, sizeof(msg), sig, siglen) != CRYPT_SUCCESS) {
            test_print_error(__func__, "CRYPT_EAL_PkeyVerify failed");
            goto cleanup;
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

cleanup:
    if (pkey) CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_Cleanup(0);
    return 0;
}

/* 主函数 */
int main(int argc, char *argv[]) {
    (void)argc;
    (void)argv;
    int ret = 0;

    printf("\n");
    printf("==============================================\n");
    printf("  OpenHiTLS Crypto Algorithm Performance Test\n");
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
