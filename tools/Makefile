CC_ARM64 ?= clang
CFLAGS_ARM64 := --target=aarch64-linux-gnu -fuse-ld=lld -ffreestanding -nostdlib -static -Os \
	-fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
	-fno-unwind-tables -Wl,--build-id=none -Wall -Wextra

all: fvctl

fvctl: fvctl.c ../include/fuseveil_uapi.h ../kernel/fv_unicode.h ../kernel/fv_policy.h
	$(CC_ARM64) $(CFLAGS_ARM64) -o $@ fvctl.c
	llvm-strip -s $@ || true

clean:
	rm -f fvctl
