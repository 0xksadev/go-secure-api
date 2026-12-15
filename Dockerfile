# syntax=docker/dockerfile:1

# ---- build stage ---------------------------------------------------------
FROM golang:1.27.5-alpine AS build

WORKDIR /src

# Cache module downloads separately from source changes.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .

# Static, reproducible build; no VCS metadata or paths embedded.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -buildid=" \
    -o /out/api ./cmd/api

# ---- runtime stage -------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/api /api

# distroless nonroot runs as UID/GID 65532 with no shell or package manager.
USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/api"]
