FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
# 前端（web/）依赖私有的 @star/ui 仓库，需先在本机构建：cd web && pnpm install && pnpm build
COPY go.mod go.sum *.go *.html *.js *.css *.ico ./
COPY internal/ ./internal/
COPY web/dist/ ./web/dist/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/starpanel . \
    && install -d -m 0750 /rootfs/data

# busybox 提供 sh、wget 等命令，供规则的「地址变化时执行脚本」使用；只多约 1~2 MB。
FROM busybox:stable-musl
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/starpanel /starpanel
COPY --from=build --chown=65532:65532 /rootfs/ /
USER 65532:65532
ENTRYPOINT ["/starpanel"]
CMD ["web", "-rules-file", "/data/rules.json"]
