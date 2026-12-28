.PHONY: test demo build-host build-ims build-u10s clean

MBEDTLS_DIR ?= ../f50-workspace/mbedtls
ZIG ?= zig

test:
	cargo test

demo:
	cargo run -- --demo --listen 127.0.0.1:9090

build-host:
	cargo build --release

# Build pure-C VoLTE + VoWiFi static ARMv7 soft-float engine for ZTE U10S (~155 KB)
build-ims:
	mkdir -p dist
	$(ZIG) cc -target arm-linux-musleabi -mcpu=generic+v7a+soft_float -Os -static -s \
		-Wall -Wextra -DMBEDTLS_CONFIG_FILE='"mbedtls_config.h"' \
		-Iims-engine -I$(MBEDTLS_DIR)/include \
		ims-engine/main.c ims-engine/u10s_at.c ims-engine/ike_esp.c \
		ims-engine/sms_pdu.c ims-engine/sip_ims.c \
		$(MBEDTLS_DIR)/library/aes.c $(MBEDTLS_DIR)/library/sha1.c \
		$(MBEDTLS_DIR)/library/sha256.c $(MBEDTLS_DIR)/library/md5.c \
		$(MBEDTLS_DIR)/library/bignum.c $(MBEDTLS_DIR)/library/base64.c \
		$(MBEDTLS_DIR)/library/platform_util.c $(MBEDTLS_DIR)/library/constant_time.c \
		-o dist/u10s-ims
	ls -lh dist/u10s-ims

# Cross-compile pure soft-float Rust simctl static binary for ZTE U10S (NO VFP/NEON + Linux 3.4 getrandom fix!)
build-u10s:
	mkdir -p dist
	RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static -C link-arg=--wrap=syscall" \
		cargo build --release --features u10s-wrap-syscall --target arm-unknown-linux-musleabi
	cp target/arm-unknown-linux-musleabi/release/simctl dist/simctl-u10s
	ls -lh dist/simctl-u10s

clean:
	cargo clean
	rm -rf dist
