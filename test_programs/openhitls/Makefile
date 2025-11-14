CC = gcc
CFLAGS = -Wall -Wextra -O2 -g
HITLS_ROOT = ../../openHiTLS
HITLS_INC = -I$(HITLS_ROOT)/include -I$(HITLS_ROOT)/include/crypto -I$(HITLS_ROOT)/include/bsl -I$(HITLS_ROOT)/include/tls -I$(HITLS_ROOT)/include/pki -I$(HITLS_ROOT)/platform/Secure_C/include
HITLS_LIB = -L$(HITLS_ROOT)/build -L$(HITLS_ROOT)/platform/Secure_C/lib -lhitls_tls -lhitls_pki -lhitls_crypto -lhitls_bsl -lboundscheck

COMMON_DIR = ../common
COMMON_INC = -I$(COMMON_DIR)
COMMON_LIB = -L$(COMMON_DIR) -ltest_utils
COMMON_LIB_FILE = $(COMMON_DIR)/libtest_utils.a

LDFLAGS = -lpthread -lm -ldl

# 目标程序
TARGETS = test_crypto test_tlcp_handshake test_tlcp_throughput

all: $(TARGETS)

# All test programs depend on common library
test_crypto: test_crypto.c $(COMMON_LIB_FILE)
	$(CC) $(CFLAGS) $(HITLS_INC) $(COMMON_INC) $< \
		-L$(HITLS_ROOT)/build -L$(HITLS_ROOT)/platform/Secure_C/lib -lhitls_crypto -lhitls_bsl -lhitls_pki -lboundscheck \
		$(COMMON_LIB) $(LDFLAGS) -o $@

test_tlcp_handshake: test_tlcp_handshake.c $(COMMON_LIB_FILE)
	$(CC) $(CFLAGS) $(HITLS_INC) $(COMMON_INC) $< \
		$(HITLS_LIB) $(COMMON_LIB) $(LDFLAGS) -o $@

test_tlcp_throughput: test_tlcp_throughput.c $(COMMON_LIB_FILE)
	$(CC) $(CFLAGS) $(HITLS_INC) $(COMMON_INC) $< \
		$(HITLS_LIB) $(COMMON_LIB) $(LDFLAGS) -o $@

# Build common library if it doesn't exist
$(COMMON_LIB_FILE):
	$(MAKE) -C $(COMMON_DIR)

clean:
	rm -f $(TARGETS) *.o

run: test_crypto
	./test_crypto

run_tlcp_handshake: test_tlcp_handshake
	./test_tlcp_handshake

run_tlcp_throughput: test_tlcp_throughput
	./test_tlcp_throughput

.PHONY: all clean run run_tlcp_handshake run_tlcp_throughput
