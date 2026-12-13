# syntax=docker/dockerfile:1

# The admin UI is plain static files, so it is built once on the host's platform.
FROM --platform=$BUILDPLATFORM node:24-alpine AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Build on the host's native platform and cross-compile, so multi-arch builds need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
COPY --from=ui /src/internal/adminui/dist ./internal/adminui/dist
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/toolkeep ./cmd/toolkeep
# The audit archive directory must exist, owned by nonroot, for a volume mounted there.
RUN mkdir -p /out/audit
# The licenses of Toolkeep and of the third-party code compiled and bundled into it, with
# the same modes wherever the image is built.
RUN mkdir -p /out/doc && install -m 0644 LICENSE THIRD_PARTY_NOTICES /out/doc/

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/toolkeep /toolkeep
COPY --from=build --chown=65532:65532 /out/audit /var/lib/toolkeep/audit
# Next to the base image's own notices.
COPY --from=build /out/doc /usr/share/doc/toolkeep
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 CMD ["/toolkeep", "healthcheck"]
ENTRYPOINT ["/toolkeep"]
CMD ["serve"]
