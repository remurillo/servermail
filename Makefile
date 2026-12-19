.PHONY: build test clean package-deb package-rpm sync-desktop

BIN_DIR := bin
VERSION := 2.1.1
ARCH    := amd64

sync-desktop:
	./scripts/sync-desktop-ui.sh

build:
	@mkdir -p $(BIN_DIR)
	go build -o $(BIN_DIR)/servermail-server ./cmd/servermail-server
	go build -o $(BIN_DIR)/servermail-agent ./cmd/servermail-agent
	go build -o $(BIN_DIR)/servermail ./cmd/servermail




test:
	go test -v ./...

clean:
	rm -rf $(BIN_DIR) dist

package-deb: build
	@mkdir -p dist
	@if command -v nfpm >/dev/null 2>&1; then \
		nfpm package --config packaging/nfpm.yaml --packager deb --target dist/; \
	else \
		./packaging/build_deb.sh $(VERSION) $(ARCH); \
	fi

package-rpm: build
	@mkdir -p dist
	@if command -v nfpm >/dev/null 2>&1; then \
		nfpm package --config packaging/nfpm-rpm.yaml --packager rpm --target dist/; \
	else \
		./packaging/build_rpm.sh $(VERSION) x86_64; \
	fi
