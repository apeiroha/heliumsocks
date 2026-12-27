# ui-socks5 — Low-memory, high-performance SOCKS5 server
# Built on clang-23, ISO C23, glibc, and https://github.com/apeiroha/ui

CC       ?= clang-23
STD      ?= c23
BUILD    ?= release
UI_DIR   ?= third_party/ui
UI_REPO  ?= https://github.com/apeiroha/ui.git

# Architecture target for ui_switch.S (x86_64)
CFLAGS_COMMON := -std=$(STD) -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration \
                 -D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -Isrc -I$(UI_DIR) \
                 -fno-strict-aliasing -fno-pie

ifeq ($(BUILD),release)
  CFLAGS_OPT := -O3 -DNDEBUG -fomit-frame-pointer -ffunction-sections -fdata-sections -flto
  # clang 链接 LTO 需要显式 lld; gcc 的 -flto 用自带 lto 插件。
  # 探测 PATH 中可用的 ld.lld（含发行版版本后缀），取名字部分传给
  # -fuse-ld=<name>（clang 会查找 ld.<name>）。找不到则省略 fuse-ld，
  # 由 clang 的默认 LTO 插件链接。
  LLD_NAME := $(firstword $(foreach v,lld lld-23 lld-22 lld-20 lld-19,                 $(if $(shell command -v ld.$(v) 2>/dev/null),$(v),)))
  CC_IS_CLANG := $(findstring clang,$(shell $(CC) --version 2>/dev/null | head -1))
  ifeq ($(CC_IS_CLANG),clang)
    ifneq ($(LLD_NAME),)
      LDFLAGS_OPT := -flto -fuse-ld=$(LLD_NAME) -Wl,--gc-sections -s
    else
      LDFLAGS_OPT := -flto -Wl,--gc-sections -s
    endif
  else
    LDFLAGS_OPT := -flto -Wl,--gc-sections -s
  endif
else
  CFLAGS_OPT := -O0 -g3 -fno-omit-frame-pointer
  LDFLAGS_OPT :=
endif

CFLAGS   := $(CFLAGS_COMMON) $(CFLAGS_OPT) $(EXTRA_CFLAGS)
LDFLAGS  := -no-pie -pthread $(LDFLAGS_OPT) $(EXTRA_LDFLAGS)
LDLIBS   := -lpthread

# apeiroha/ui runtime sources (zero third-party deps)
UI_SRC := $(UI_DIR)/ui.c \
          $(UI_DIR)/ui_core.c \
          $(UI_DIR)/ui_stack.c \
          $(UI_DIR)/ui_chan.c \
          $(UI_DIR)/ui_sync.c \
          $(UI_DIR)/ui_io.c \
          $(UI_DIR)/ui_waitq.c \
          $(UI_DIR)/start.c
UI_ASM := $(UI_DIR)/ui_switch.S

APP_SRC := src/config.c \
           src/socks5.c \
           src/freedom.c \
           src/relay.c \
           src/server.c \
           src/main.c

BUILD_DIR := build
TARGET    := $(BUILD_DIR)/ui-socks5
TEST_BIN  := $(BUILD_DIR)/test_socks5_codec

UI_OBJ  := $(patsubst $(UI_DIR)/%.c,$(BUILD_DIR)/ui/%.o,$(UI_SRC)) \
           $(BUILD_DIR)/ui/ui_switch.o
APP_OBJ := $(patsubst src/%.c,$(BUILD_DIR)/app/%.o,$(APP_SRC))

.PHONY: all deps clean test test-codec install-check

all: $(TARGET)

# Fetch apeiroha/ui into third_party/ui if not already present
deps:
	@if [ ! -f "$(UI_DIR)/ui.h" ]; then \
		echo "Fetching apeiroha/ui into $(UI_DIR)..."; \
		mkdir -p $(dir $(UI_DIR)); \
		git clone --depth=1 $(UI_REPO) $(UI_DIR); \
	else \
		echo "apeiroha/ui already present at $(UI_DIR)"; \
	fi

$(UI_DIR)/ui.h:
	@$(MAKE) deps

$(BUILD_DIR)/ui/%.o: $(UI_DIR)/%.c $(UI_DIR)/ui.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-pedantic -Wno-unused-parameter -c $< -o $@

$(BUILD_DIR)/ui/ui_switch.o: $(UI_DIR)/ui_switch.S $(UI_DIR)/ui.h
	@mkdir -p $(dir $@)
	$(CC) -c $< -o $@

$(BUILD_DIR)/app/%.o: src/%.c $(UI_DIR)/ui.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET): $(UI_OBJ) $(APP_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(UI_OBJ) $(APP_OBJ) $(LDFLAGS) $(LDLIBS) -o $@
	@echo "Built $@ ($(CC), -std=$(STD), $(BUILD), glibc)"

# Standalone protocol codec test (no io_uring / apeiroha/ui required)
test-codec:
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=$(STD) -Wall -Wextra -Wpedantic -D_GNU_SOURCE -DUI_SOCKS5_STANDALONE_CODEC \
	      -O2 -Isrc src/socks5.c src/config.c tests/test_socks5_codec.c -o $(TEST_BIN)
	./$(TEST_BIN)

test: test-codec

install-check:
	@which $(CC) >/dev/null 2>&1 || (echo "Compiler $(CC) not found"; exit 1)
	@$(CC) --version

clean:
	rm -rf $(BUILD_DIR)
