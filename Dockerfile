FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=
WORKDIR /src
# 前端需先构建到 web/dist（cd web && pnpm install && pnpm build），随后嵌入二进制。
COPY go.mod go.sum ./
RUN go mod download
COPY *.go *.ico VERSION ./
COPY internal/ ./internal/
COPY web/dist/ ./web/dist/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/starpanel . \
    && install -d -m 0750 /rootfs/data

# busybox 提供 sh、wget 等命令，供规则的「地址变化时执行脚本」使用；只多约 1~2 MB。
FROM busybox:stable-musl
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/starpanel /starpanel
COPY --from=build --chown=65532:65532 /rootfs/ /
USER 65532:65532
ENTRYPOINT ["/starpanel"]
CMD ["web", "-rules-file", "/data/rules.json"]
