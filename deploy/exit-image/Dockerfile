# Ephemeral Lochness exit-node image for Fly.io Machines (and other microVMs).
# Build linux/amd64 binaries first, then build/push from the repo root:
#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/linux-amd64/lochnessd ./cmd/lochnessd
#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/linux-amd64/lochness ./cmd/lochness
#   flyctl deploy --build-only --push --app <your-fly-app> --dockerfile deploy/exit-image/Dockerfile --image-label latest

FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates iproute2 iptables && \
    rm -rf /var/lib/apt/lists/*
COPY bin/linux-amd64/lochnessd /usr/local/bin/lochnessd
COPY bin/linux-amd64/lochness /usr/local/bin/lochness
COPY deploy/exit-image/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/lochnessd /usr/local/bin/lochness /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
