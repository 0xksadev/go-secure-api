.PHONY: run build test test-race cover vet fmt staticcheck gosec vuln security poc docker-build docker-run clean

run:
	@test -n "$$JWT_SECRET" || (echo "JWT_SECRET is required (export JWT_SECRET=$$(openssl rand -hex 32))" >&2; exit 1)
	go run ./cmd/api

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/api ./cmd/api

test:
	go test ./...

test-race:
	go test -race ./...

cover:
	go test -coverpkg=./... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

vet:
	go vet ./...

fmt:
	test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal && exit 1)

staticcheck:
	staticcheck ./...

gosec:
	gosec -quiet ./...

vuln:
	govulncheck ./...

security:
	bash scripts/security-review.sh

poc:
	bash scripts/poc_security.sh

docker-build:
	docker build -t go-secure-api:local .

docker-run:
	docker compose up --build

clean:
	rm -rf bin coverage.out coverage.html
