# One image with every node program (dealer, member, sidecar, vps, smoke), for linux/arm64
# and linux/amd64 (plan §1.2): docker buildx build --platform linux/arm64,linux/amd64 ...
# Pure Go (CGO_ENABLED=0), so the runtime image needs no C library.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY contracts ./contracts
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/ \
      ./cmd/dealer ./cmd/member ./cmd/sidecar ./cmd/vps ./cmd/smoke \
 && mkdir -p /dirs/keys /dirs/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY config /config
COPY params/pqch_params.json /params/pqch_params.json
# Named volumes mounted here start with this ownership, so the non-root user can write them.
COPY --from=build --chown=nonroot:nonroot /dirs/keys /keys
COPY --from=build --chown=nonroot:nonroot /dirs/data /data
USER nonroot
