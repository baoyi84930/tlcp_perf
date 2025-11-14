#ifndef TEST_UTILS_H
#define TEST_UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <unistd.h>

/* ==================== 测试参数定义 ==================== */

/* 密码算法测试参数 */
#define SM4_TEST_DATA_SIZE    (1024 * 1024)    /* 1MB */
#define SM4_TEST_ITERATIONS   1000              /* 迭代1000次 */

#define SM3_TEST_DATA_SIZE    (1024 * 1024)    /* 1MB */
#define SM3_TEST_ITERATIONS   1000              /* 迭代1000次 */

#define SM2_TEST_ITERATIONS   10000             /* SM2签名测试10000次 */
#define SM2_TEST_MSG_SIZE     32                /* 测试消息32字节 */

/* 握手测试参数 */
#define HANDSHAKE_SERVER_PORT  4433             /* 服务端监听端口 */
#define HANDSHAKE_TEST_DURATION 10              /* 测试持续时间（秒） */
#define HANDSHAKE_WARMUP_COUNT  10              /* 预热握手次数 */

/* 吞吐测试参数 */
#define THROUGHPUT_SERVER_PORT 4434             /* 服务端监听端口 */
#define THROUGHPUT_DATA_SIZE   (100 * 1024 * 1024)  /* 传输100MB数据 */
#define THROUGHPUT_BUFFER_SIZE (16 * 1024)      /* 16KB缓冲区 */

/* 错误码定义 */
#define TEST_SUCCESS           0
#define TEST_ERROR_INIT       -1    /* 库初始化失败 */
#define TEST_ERROR_KEY_GEN    -2    /* 密钥生成失败 */
#define TEST_ERROR_ENCRYPT    -3    /* 加密失败 */
#define TEST_ERROR_DECRYPT    -4    /* 解密失败 */
#define TEST_ERROR_SIGN       -5    /* 签名失败 */
#define TEST_ERROR_VERIFY     -6    /* 验签失败 */
#define TEST_ERROR_NETWORK    -7    /* 网络错误 */
#define TEST_ERROR_HANDSHAKE  -8    /* 握手失败 */
#define TEST_ERROR_CERT       -9    /* 证书错误 */

/* ==================== 数据结构定义 ==================== */

/* 高精度计时器 */
typedef struct {
    struct timeval start;
    struct timeval end;
} test_timer_t;

/* 测试结果结构 */
typedef struct {
    char test_name[128];       /* 测试名称 */
    double elapsed_seconds;     /* 耗时（秒） */
    size_t data_size;          /* 数据大小（字节） */
    int iterations;            /* 迭代次数 */
    double throughput_mbps;    /* 吞吐量（MB/s） */
    double ops_per_second;     /* 操作每秒 */
    long rss_kb;               /* RSS内存（KB） */
    long peak_rss_kb;          /* 峰值内存（KB） */
} test_result_t;

/* ==================== 计时器函数 ==================== */

void test_timer_start(test_timer_t *timer);
void test_timer_stop(test_timer_t *timer);
double test_timer_elapsed_seconds(const test_timer_t *timer);
double test_timer_elapsed_ms(const test_timer_t *timer);

/* ==================== 内存测量函数 ==================== */

long test_get_current_rss_kb(void);
long test_get_peak_rss_kb(void);

/* ==================== 数据生成函数 ==================== */

void test_generate_random_data(unsigned char *buf, size_t len, unsigned int seed);
void test_generate_pattern_data(unsigned char *buf, size_t len, unsigned char pattern);

/* ==================== 输出函数 ==================== */

void test_print_separator(const char *title);
void test_print_start(const char *test_name);
void test_print_end(void);
void test_print_error(const char *func, const char *msg);
void test_print_result(const test_result_t *result);
void test_print_json_result(const test_result_t *result, const char *library_name);

/* ==================== 辅助函数 ==================== */

double test_calculate_throughput_mbps(size_t data_size, double elapsed_seconds);
double test_calculate_ops_per_second(int operations, double elapsed_seconds);
void test_result_init(test_result_t *result, const char *test_name);

#endif /* TEST_UTILS_H */
