prefix = /usr/local
bindir = $(prefix)/bin
PROG = shkar5ki
CARGO ?= cargo
TARGET_DIR = target/release/$(PROG)

.PHONY: all build dev test check doc install clean musl

all: build

build:
	$(CARGO) build --release

dev:
	$(CARGO) build

test:
	$(CARGO) test

check:
	$(CARGO) clippy --all-targets -- -D warnings
	$(CARGO) fmt --check

doc:
	$(CARGO) doc --no-deps

install: build
	install -D -m 755 $(TARGET_DIR) $(DESTDIR)$(bindir)/$(PROG)

clean:
	$(CARGO) clean

musl:
	$(CARGO) build --release --target x86_64-unknown-linux-musl
