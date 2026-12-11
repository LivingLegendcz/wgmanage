BINARY   := wgmanage
BUILD_DIR := ./build
CMD      := ./cmd/wgmanage
VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS  := -ldflags "-X main.version=$(VERSION) -s -w"

.PHONY: build test lint vulncheck cover install uninstall clean

build:
	mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) $(CMD)
	@echo "✓ Build: $(BUILD_DIR)/$(BINARY)"

test:
	go test ./... -v -race

lint:
	@test -z "$$(gofmt -l .)" || { echo "gofmt:"; gofmt -l .; exit 1; }
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

install: build
	# Binary
	install -Dm755 $(BUILD_DIR)/$(BINARY) /usr/local/bin/$(BINARY)
	# System user (must exist before files are chowned to it)
	id -u wgmanage >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin wgmanage
	# Config: owned by root (the service cannot modify it), readable by the service group
	install -d -m750 -o root -g wgmanage /etc/wgmanage
	[ -f /etc/wgmanage/config.toml ] || install -m640 -o root -g wgmanage config.example.toml /etc/wgmanage/config.toml
	chown root:wgmanage /etc/wgmanage/config.toml
	chmod 640 /etc/wgmanage/config.toml
	# Data directory
	install -d -m750 -o wgmanage -g wgmanage /var/lib/wgmanage
	# WireGuard config dir: the service writes <iface>.conf, root (wg-quick) reads it
	install -d -m700 /etc/wireguard
	chgrp wgmanage /etc/wireguard
	chmod 770 /etc/wireguard
	for f in /etc/wireguard/*.conf; do [ -e "$$f" ] && chgrp wgmanage "$$f" && chmod 660 "$$f"; done; true
	# systemd
	install -Dm644 wgmanage.service /etc/systemd/system/wgmanage.service
	systemctl daemon-reload
	@echo ""
	@echo "✓ Instalace dokončena!"
	@echo ""
	@echo "Další kroky:"
	@echo "  1. Vygeneruj master_secret:  wgmanage apikey generate-secret"
	@echo "  2. Vygeneruj API klíč:       wgmanage apikey generate"
	@echo "  3. Uprav config:             /etc/wgmanage/config.toml (api_key i master_secret jsou povinné)"
	@echo "  4. Spusť:                    systemctl enable --now wgmanage"

uninstall:
	systemctl stop wgmanage 2>/dev/null || true
	systemctl disable wgmanage 2>/dev/null || true
	rm -f /usr/local/bin/$(BINARY)
	rm -f /etc/systemd/system/wgmanage.service
	systemctl daemon-reload
	@echo "✓ wgmanage odinstalován (data v /var/lib/wgmanage zachována)"

clean:
	rm -rf $(BUILD_DIR)
