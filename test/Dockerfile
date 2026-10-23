# syntax=docker/dockerfile:1
# Test-only servers for the development stack (fakeupstream, fakeoidc). Build from the
# repository root with --build-arg TOOL=<name>.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS TARGETARCH TOOL
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/tool ./test/${TOOL}

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/tool /tool
USER nonroot:nonroot
HEALTHCHECK --interval=5s --timeout=5s --retries=10 CMD ["/tool", "healthcheck"]
ENTRYPOINT ["/tool"]
