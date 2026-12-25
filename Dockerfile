# UI stage: build the React Control Room into internal/api/web for go:embed.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS ui

WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
# vite.config outDir is ../internal/api/web (relative to web/)
RUN npm run build

# Build stage. Base images are pinned by digest; bump tag and digest together.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder

# Install only what we need for BPF compilation
RUN apk add --no-cache \
    clang \
    llvm \
    build-base \
    libbpf-dev \
    linux-headers \
    make

ENV GOCACHE=/root/.cache/go-build
ENV GOMODCACHE=/go/pkg/mod

WORKDIR /app

# Copy dependency files
COPY go.mod go.sum ./
RUN go mod download && go mod verify

# Copy source code, then overlay the freshly built SPA so the image does not
# depend on whatever was last committed under internal/api/web.
COPY . .
COPY --from=ui /src/internal/api/web ./internal/api/web

# Build eBPF program
RUN make bpf

# Build metadata is passed in from the caller (Makefile / CI workflow). The
# .git tree is not present in the build context (see .dockerignore), so we
# never shell out to git here.
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

# Build Go binary with version metadata stamped via ldflags.
RUN CGO_ENABLED=0 go build \
    -ldflags="-s -w -X github.com/zrougamed/cerberus/internal/version.Commit=${COMMIT} -X github.com/zrougamed/cerberus/internal/version.Date=${BUILD_DATE}" \
    -o cerberus cmd/cerberus/main.go

# Runtime stage
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

# Apply Alpine security updates released after the pinned base image, then
# install minimal runtime dependencies.
RUN apk upgrade --no-cache && apk add --no-cache \
    ca-certificates \
    iproute2

WORKDIR /app

# Copy compiled artifacts
COPY --from=builder /app/cerberus /app/cerberus
COPY --from=builder /app/build/cerberus_tc.o /app/cerberus_tc.o

# Create data directory. The process stays root: attaching TC/BPF programs
# needs CAP_BPF/CAP_NET_ADMIN (see SECURITY-EXCEPTIONS.md).
RUN mkdir -p -m 0750 /app/data

CMD ["./cerberus"]
