BINARY   := wgmanage
BUILD_DIR := ./build
CMD      := ./cmd/wgmanage
VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS  := -ldflags "-X main.version=$(VERSION) -s -w"

.PHONY: build test lint vulncheck cover e2e e2e-vm install uninstall clean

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

# End-to-end test v jednorázovém QEMU virtuálu (hostitel se nemění)
e2e-vm:
	test/e2e/run-vm.sh

# End-to-end test přímo na tomto stroji — MĚNÍ SYSTÉM (make install, wg0, netns);
# jen pro testovací VM / CI runner
e2e: build
	sudo test/e2e/e2e.sh $(CURDIR)

install: build
	# Binary
	install -Dm755 $(BUILD_DIR)/$(BINARY) /usr/local/bin/$(BINARY)
	# System user + group (--user-group: also on distros without USERGROUPS_ENAB)
	id -u wgmanage >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin wgmanage
	getent group wgmanage >/dev/null || groupadd --system wgmanage
	# Config: owned by root (the service cannot modify it), readable by the service group
	install -d -m750 -o root -g wgmanage /etc/wgmanage
	[ -f /etc/wgmanage/config.toml ] || install -m640 -o root -g wgmanage config.example.toml /etc/wgmanage/config.toml
	chown root:wgmanage /etc/wgmanage/config.toml
	chmod 640 /etc/wgmanage/config.toml
	# Data directory: everything inside belongs to the service (older versions
	# left root-owned files behind when the CLI was run as root)
	install -d -m750 -o wgmanage -g wgmanage /var/lib/wgmanage
	chown -R wgmanage:wgmanage /var/lib/wgmanage
	# SELinux (RHEL/Fedora): wg-quick runs as wireguard_t and must read
	# /var/lib/wgmanage/<iface>.peers. The module labels the data dir and
	# allows exactly that. Skipped without SELinux (Debian, Ubuntu).
	if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then \
		semodule -i selinux/wgmanage.cil && restorecon -R /var/lib/wgmanage && echo "✓ SELinux modul wgmanage"; \
	fi
	# WireGuard config dir: root only. The service never writes here; wg-quick
	# loads the peers from /var/lib/wgmanage/<iface>.peers via `wg addconf`.
	install -d -m700 -o root -g root /etc/wireguard
	chown root:root /etc/wireguard
	chmod 700 /etc/wireguard
	for f in /etc/wireguard/*.conf; do [ -e "$$f" ] && chown root:root "$$f" && chmod 600 "$$f"; done; true
	# Existing installation: convert wg-quick configs (backup is kept)
	/usr/local/bin/$(BINARY) interface setup 2>/dev/null || echo "ℹ wgmanage interface setup přeskočen (nová instalace nebo chybí config) — spusť ho po konfiguraci"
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
	@echo "  5. wg-quick konfigurace:     wgmanage interface setup && systemctl restart wg-quick@wg0"
	@echo "  Upgrade: viz README, sekce UPGRADING"

uninstall:
	systemctl stop wgmanage 2>/dev/null || true
	systemctl disable wgmanage 2>/dev/null || true
	rm -f /usr/local/bin/$(BINARY)
	rm -f /etc/systemd/system/wgmanage.service
	systemctl daemon-reload
	# SELinux module: data stay, so relabel them back to the default type
	if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled && semodule -l | grep -qx wgmanage; then \
		semodule -r wgmanage && { restorecon -R /var/lib/wgmanage 2>/dev/null || true; }; \
	fi
	@echo "✓ wgmanage odinstalován (data v /var/lib/wgmanage zachována)"

clean:
	rm -rf $(BUILD_DIR)
