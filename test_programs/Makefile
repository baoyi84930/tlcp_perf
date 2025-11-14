# TLCP Protocol Stack Performance Testing - Top-level Makefile
#
# This Makefile manages the build order for all test programs
# Ensures common library is built before protocol stack tests

# Subdirectories
COMMON_DIR = common
STACK_DIRS = gmssl tongsuo openhitls

# All directories
ALL_DIRS = $(COMMON_DIR) $(STACK_DIRS)

# Default target: build all
all: common stacks

# Build common library first (required by all stack tests)
common:
	@echo "======================================"
	@echo "Building common test utilities..."
	@echo "======================================"
	$(MAKE) -C $(COMMON_DIR)

# Build all protocol stack tests (depends on common)
stacks: common
	@echo ""
	@echo "======================================"
	@echo "Building protocol stack tests..."
	@echo "======================================"
	@for dir in $(STACK_DIRS); do \
		echo ""; \
		echo "Building $$dir tests..."; \
		$(MAKE) -C $$dir || exit 1; \
	done
	@echo ""
	@echo "======================================"
	@echo "All test programs built successfully"
	@echo "======================================"

# Build specific stack (still requires common)
gmssl: common
	$(MAKE) -C gmssl

tongsuo: common
	$(MAKE) -C tongsuo

openhitls: common
	$(MAKE) -C openhitls

# Clean all build artifacts
clean:
	@echo "Cleaning all test programs..."
	@for dir in $(ALL_DIRS); do \
		echo "Cleaning $$dir..."; \
		$(MAKE) -C $$dir clean; \
	done
	@echo "Clean complete"

# Display build information
info:
	@echo "TLCP Performance Testing Build System"
	@echo "======================================"
	@echo "Available targets:"
	@echo "  all       - Build common library and all stack tests (default)"
	@echo "  common    - Build common test utilities only"
	@echo "  stacks    - Build all stack tests (requires common)"
	@echo "  gmssl     - Build GmSSL tests only"
	@echo "  tongsuo   - Build Tongsuo tests only"
	@echo "  openhitls - Build OpenHiTLS tests only"
	@echo "  clean     - Clean all build artifacts"
	@echo "  info      - Display this information"
	@echo ""
	@echo "Build order:"
	@echo "  1. common (libtest_utils.a)"
	@echo "  2. gmssl, tongsuo, openhitls (in parallel)"

.PHONY: all common stacks gmssl tongsuo openhitls clean info
