.PHONY: help build test test-unit test-race clean install lint fmt fmt-check vet vuln docs golden

# Packages whose tests compare output against testdata/*.golden files
GOLDEN_PKGS := ./cmd ./internal/render ./integration/cli

# Default target
help:
	@echo "Corsac - Stateful SSH spraying and post-exploitation"
	@echo ""
	@echo "Available targets:"
	@echo "  make build       - Build the Corsac binary (CGO_ENABLED=0, -trimpath)"
	@echo "  make test        - Run all tests"
	@echo "  make test-race   - Run race-detector unit tests"
	@echo "  make lint        - Run linters"
	@echo "  make fmt         - Format code"
	@echo "  make fmt-check   - Fail if any file needs gofmt"
	@echo "  make vet         - Run go vet"
	@echo "  make vuln        - Run govulncheck"
	@echo "  make docs        - Regenerate CLI and configuration references"
	@echo "  make golden      - Rewrite golden test snapshots"
	@echo "  make clean       - Clean build artifacts"
	@echo "  make install     - Install Corsac binary"

# Build the binary
build:
	@echo "Building Corsac..."
	CGO_ENABLED=0 go build -trimpath -o corsac .

# Run all tests
test:
	go test ./...

# Run unit tests only (fast)
test-unit:
	@echo "Running unit tests..."
	go test -short ./...

# Run race-detector unit tests
test-race:
	@echo "Running race tests..."
	go test -race -short ./...

# Lint code with the golangci-lint binary on PATH.
lint: vet
	@echo "Linting code..."
	golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...

# Format code
fmt:
	@echo "Formatting code..."
	go fmt ./...

# Check formatting without rewriting files
fmt-check:
	@diff="$$(gofmt -d .)"; if [ -n "$$diff" ]; then printf '%s\n' "$$diff"; echo "gofmt needed (run make fmt)"; exit 1; fi

# Run go vet
vet:
	@echo "Running go vet..."
	go vet ./...

# Scan dependencies for known vulnerabilities
vuln:
	@echo "Running govulncheck..."
	govulncheck ./...

# Regenerate executable command and configuration references
docs:
	@echo "Generating documentation..."
	go run ./internal/docgen

# Rewrite golden snapshots; review the diff before committing
golden:
	@echo "Updating golden snapshots..."
	go test -count=1 $(GOLDEN_PKGS) -update

# Clean build artifacts
clean:
	@echo "Cleaning..."
	rm -f corsac
	go clean

# Install binary to GOPATH/bin
install:
	@echo "Installing Corsac..."
	go install .

# Development workflow
dev: fmt vet test-unit build
	@echo "Development checks passed"
