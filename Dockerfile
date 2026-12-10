ARG NODE_IMAGE=docker.io/library/node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
ARG GO_IMAGE=docker.io/library/golang:1.26.12-alpine@sha256:e48d0fb2a2d1aa6959b08cc4424ac6ec0f166af3812b6beec13b56dfc401c674

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci
COPY web ./
RUN npm run build

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd cmd
COPY internal internal
COPY --from=web /src/internal/webui/dist internal/webui/dist
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
      -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
      -o /out/drydock ./cmd/drydock \
 && install -d -m 0700 /out/root/tmp

FROM scratch
LABEL org.opencontainers.image.title="Drydock" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/drydock /drydock
COPY --from=build --chown=65532:65532 /out/root/ /
USER 65532:65532
ENV DRYDOCK_LISTEN=0.0.0.0:8443
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/drydock", "health"]
ENTRYPOINT ["/drydock"]
CMD ["serve"]
