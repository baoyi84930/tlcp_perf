CC = gcc
CFLAGS = -Wall -Wextra -O2 -g
AR = ar

# 目标
all: libtest_utils.a

# 编译对象文件
test_utils.o: test_utils.c test_utils.h
	$(CC) $(CFLAGS) -c test_utils.c -o test_utils.o

# 创建静态库
libtest_utils.a: test_utils.o
	$(AR) rcs libtest_utils.a test_utils.o

# 清理
clean:
	rm -f *.o *.a

.PHONY: all clean
