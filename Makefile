.PHONY: build test lint demo-scan demo-test clean

BINARY := bin/mcp-preflight

build:
	go build -o $(BINARY) ./cmd/mcp-preflight

test:
	go test -race -v ./...

vet:
	go vet ./...

demo-scan: build
	./$(BINARY) scan --stdio "./$(BINARY) demo-server --stdio"

demo-test: build
	./$(BINARY) test --policy examples/mcp-policy.yaml --suite examples/mcp-tests.yaml

clean:
	rm -rf bin/ coverage.out
