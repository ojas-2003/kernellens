# KernelLens — Build System
#
# Targets:
#   make generate  — compile eBPF C → Go bindings (requires clang)
#   make build     — build the Go binary with version info embedded
#   make install   — install to /usr/local/bin (requires root)
#   make clean     — remove build artifacts
#   make all       — generate + build (default)
#
# Prerequisites:
#   - Linux kernel 5.8+ with BTF
#   - Go 1.21+
#   - Clang (for eBPF compilation)
#   - Kernel headers (linux-headers or equivalent)

BINARY    := kernellens
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT    := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE      := $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS   := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
INSTALL_DIR := /usr/local/bin

.PHONY: all generate build install clean tag

all: generate build

generate:
	@echo "==> Compiling eBPF program..."
	go generate ./...

build:
	@echo "==> Building $(BINARY) $(VERSION) ($(COMMIT))..."
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) .
	@echo "==> Done: ./$(BINARY)"

install: build
	@echo "==> Installing to $(INSTALL_DIR)/$(BINARY)..."
	install -m 755 $(BINARY) $(INSTALL_DIR)/$(BINARY)
	@echo "==> Installed. Run with: sudo $(BINARY)"

clean:
	@echo "==> Cleaning..."
	rm -f $(BINARY)
	rm -f bpf_bpfe*.go bpf_bpfe*.o
	@echo "==> Clean."

# Tag a new release — pushes a git tag which triggers the GitHub Actions release workflow.
# Usage: make tag V=1.0.0
tag:
ifndef V
	$(error Usage: make tag V=1.0.0)
endif
	@echo "==> Tagging v$(V)..."
	git tag -a "v$(V)" -m "Release v$(V)"
	git push origin "v$(V)"
	@echo "==> Tag v$(V) pushed. GitHub Actions will build and publish the release."
