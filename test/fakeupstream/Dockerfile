# syntax=docker/dockerfile:1
# Test-only upstream MCP server for the development stack. Build from the repository root.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/fakeupstream ./test/fakeupstream

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/fakeupstream /fakeupstream
USER nonroot:nonroot
EXPOSE 9000
HEALTHCHECK --interval=5s --timeout=5s --retries=10 CMD ["/fakeupstream", "healthcheck"]
ENTRYPOINT ["/fakeupstream"]
