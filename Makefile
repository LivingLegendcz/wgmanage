BINARY   := wgmanage
BUILD_DIR := ./build
CMD      := ./cmd/wgmanage
VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS  := -ldflags "-X main.version=$(VERSION) -s -w"

.PHONY: build test lint install uninstall clean

build:
	mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) $(CMD)
	@echo "✓ Build: $(BUILD_DIR)/$(BINARY)"

test:
	go test ./... -v -race

lint:
	go vet ./...
	@command -v staticcheck >/dev/null && staticcheck ./... || true

install: build
	# Binary
	install -Dm755 $(BUILD_DIR)/$(BINARY) /usr/local/bin/$(BINARY)
	# Config
	install -d /etc/wgmanage
	[ -f /etc/wgmanage/config.toml ] || install -m640 config.example.toml /etc/wgmanage/config.toml
	# Data directory
	install -d -m750 /var/lib/wgmanage
	# System user
	id -u wgmanage >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin wgmanage
	chown wgmanage:wgmanage /var/lib/wgmanage
	# systemd
	install -Dm644 wgmanage.service /etc/systemd/system/wgmanage.service
	systemctl daemon-reload
	@echo ""
	@echo "✓ Instalace dokončena!"
	@echo ""
	@echo "Další kroky:"
	@echo "  1. Vygeneruj master_secret:  wgmanage apikey generate-secret"
	@echo "  2. Vygeneruj API klíč:       wgmanage apikey generate"
	@echo "  3. Uprav config:             /etc/wgmanage/config.toml"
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
