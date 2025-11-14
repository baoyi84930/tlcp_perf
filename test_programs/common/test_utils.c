#include "test_utils.h"

/* ==================== 计时器函数实现 ==================== */

void test_timer_start(test_timer_t *timer) {
    gettimeofday(&timer->start, NULL);
}

void test_timer_stop(test_timer_t *timer) {
    gettimeofday(&timer->end, NULL);
}

double test_timer_elapsed_seconds(const test_timer_t *timer) {
    double start_sec = timer->start.tv_sec + timer->start.tv_usec / 1000000.0;
    double end_sec = timer->end.tv_sec + timer->end.tv_usec / 1000000.0;
    return end_sec - start_sec;
}

double test_timer_elapsed_ms(const test_timer_t *timer) {
    return test_timer_elapsed_seconds(timer) * 1000.0;
}

/* ==================== 内存测量函数实现 ==================== */

long test_get_current_rss_kb(void) {
    FILE *fp;
    char line[256];
    long rss_kb = 0;

    fp = fopen("/proc/self/status", "r");
    if (!fp) {
        return -1;
    }

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", &rss_kb);
            break;
        }
    }

    fclose(fp);
    return rss_kb;
}

long test_get_peak_rss_kb(void) {
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return -1;
    }
    return usage.ru_maxrss;  /* KB on Linux */
}

/* ==================== 数据生成函数实现 ==================== */

void test_generate_random_data(unsigned char *buf, size_t len, unsigned int seed) {
    srand(seed);
    for (size_t i = 0; i < len; i++) {
        buf[i] = (unsigned char)(rand() & 0xFF);
    }
}

void test_generate_pattern_data(unsigned char *buf, size_t len, unsigned char pattern) {
    memset(buf, pattern, len);
}

/* ==================== 输出函数实现 ==================== */

void test_print_separator(const char *title) {
    printf("\n");
    printf("========================================\n");
    if (title && strlen(title) > 0) {
        printf("%s\n", title);
        printf("========================================\n");
    }
}

void test_print_start(const char *test_name) {
    test_print_separator(test_name);
}

void test_print_end(void) {
    printf("========================================\n");
    printf("\n");
}

void test_print_error(const char *func, const char *msg) {
    fprintf(stderr, "[ERROR] %s: %s\n", func, msg);
}

void test_print_result(const test_result_t *result) {
    printf("Test Name: %s\n", result->test_name);
    printf("Time Elapsed: %.3f seconds\n", result->elapsed_seconds);

    if (result->data_size > 0) {
        printf("Data Size: %.2f MB\n", result->data_size / (1024.0 * 1024.0));
    }

    if (result->iterations > 0) {
        printf("Iterations: %d\n", result->iterations);
    }

    if (result->throughput_mbps > 0) {
        printf("Throughput: %.2f MB/s\n", result->throughput_mbps);
    }

    if (result->ops_per_second > 0) {
        printf("Operations/s: %.2f\n", result->ops_per_second);
    }

    if (result->rss_kb > 0) {
        printf("Memory (RSS): %.2f MB\n", result->rss_kb / 1024.0);
    }

    if (result->peak_rss_kb > 0) {
        printf("Memory (Peak): %.2f MB\n", result->peak_rss_kb / 1024.0);
    }
}

void test_print_json_result(const test_result_t *result, const char *library_name) {
    printf("{\n");
    printf("  \"library\": \"%s\",\n", library_name);
    printf("  \"test_name\": \"%s\",\n", result->test_name);
    printf("  \"elapsed_seconds\": %.3f,\n", result->elapsed_seconds);

    if (result->data_size > 0) {
        printf("  \"data_size_mb\": %.2f,\n", result->data_size / (1024.0 * 1024.0));
    }

    if (result->iterations > 0) {
        printf("  \"iterations\": %d,\n", result->iterations);
    }

    if (result->throughput_mbps > 0) {
        printf("  \"throughput_mbps\": %.2f,\n", result->throughput_mbps);
    }

    if (result->ops_per_second > 0) {
        printf("  \"ops_per_second\": %.2f,\n", result->ops_per_second);
    }

    if (result->rss_kb > 0) {
        printf("  \"rss_mb\": %.2f,\n", result->rss_kb / 1024.0);
    }

    if (result->peak_rss_kb > 0) {
        printf("  \"peak_mb\": %.2f\n", result->peak_rss_kb / 1024.0);
    }

    printf("}\n");
}

/* ==================== 辅助函数实现 ==================== */

double test_calculate_throughput_mbps(size_t data_size, double elapsed_seconds) {
    if (elapsed_seconds <= 0) {
        return 0.0;
    }
    return (data_size / (1024.0 * 1024.0)) / elapsed_seconds;
}

double test_calculate_ops_per_second(int operations, double elapsed_seconds) {
    if (elapsed_seconds <= 0) {
        return 0.0;
    }
    return operations / elapsed_seconds;
}

void test_result_init(test_result_t *result, const char *test_name) {
    memset(result, 0, sizeof(test_result_t));
    if (test_name) {
        strncpy(result->test_name, test_name, sizeof(result->test_name) - 1);
    }
}
