GO ?= go
PY ?= .venv/bin/python

.PHONY: build test test-go test-py smoke
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w' -o bin/ ./cmd/...

test: test-go test-py

test-go:
	$(GO) vet ./...
	$(GO) test -race ./...

$(PY):
	python3 -m venv .venv && .venv/bin/pip install -q -e 'phase1[test]'

test-py: $(PY)
	cd phase1 && ../$(PY) -m pytest -q

smoke:
	deploy/scripts/e2e-smoke.sh
