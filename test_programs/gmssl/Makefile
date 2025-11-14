CC = gcc
CFLAGS = -Wall -Wextra -O2 -g
GMSSL_ROOT = ../../GmSSL
GMSSL_INC = -I$(GMSSL_ROOT)/include
GMSSL_LIB = -L$(GMSSL_ROOT)/build/bin -lgmssl

COMMON_DIR = ../common
COMMON_INC = -I$(COMMON_DIR)
COMMON_LIB = -L$(COMMON_DIR) -ltest_utils
COMMON_LIB_FILE = $(COMMON_DIR)/libtest_utils.a

LDFLAGS = -lpthread -lm

# 目标程序
TARGETS = test_crypto test_tlcp_handshake test_tlcp_throughput

all: $(TARGETS)

# All test programs depend on common library
test_crypto: test_crypto.c $(COMMON_LIB_FILE)
	$(CC) $(CFLAGS) $(GMSSL_INC) $(COMMON_INC) $< \
		$(GMSSL_LIB) $(COMMON_LIB) $(LDFLAGS) -o $@

test_tlcp_handshake: test_tlcp_handshake.c $(COMMON_LIB_FILE)
	$(CC) $(CFLAGS) $(GMSSL_INC) $(COMMON_INC) $< \
		$(GMSSL_LIB) $(COMMON_LIB) $(LDFLAGS) -o $@

test_tlcp_throughput: test_tlcp_throughput.c $(COMMON_LIB_FILE)
	$(CC) $(CFLAGS) $(GMSSL_INC) $(COMMON_INC) $< \
		$(GMSSL_LIB) $(COMMON_LIB) $(LDFLAGS) -o $@

# Build common library if it doesn't exist
$(COMMON_LIB_FILE):
	$(MAKE) -C $(COMMON_DIR)

clean:
	rm -f $(TARGETS) *.o

run: test_crypto
	LD_LIBRARY_PATH=$(GMSSL_ROOT)/build/bin:$$LD_LIBRARY_PATH ./test_crypto

run_tlcp_handshake: test_tlcp_handshake
	LD_LIBRARY_PATH=$(GMSSL_ROOT)/build/bin:$$LD_LIBRARY_PATH ./test_tlcp_handshake

run_tlcp_throughput: test_tlcp_throughput
	LD_LIBRARY_PATH=$(GMSSL_ROOT)/build/bin:$$LD_LIBRARY_PATH ./test_tlcp_throughput

.PHONY: all clean run run_tlcp_handshake run_tlcp_throughput
