#!/usr/bin/env bash
# Bootstrap local SOCKS5 and HTTP CONNECT proxies for the io-net-std live
# proxy tests.
#
# Spawns two containers on a private Docker network:
#
#   - echo:  a TCP target greeting every connection with a fixed banner,
#            then closing (alpine/socat). Reachable by the proxy as
#            "echo:7"; never exposed to the host.
#   - proxy: 3proxy serving SOCKS5 and HTTP CONNECT, each on a no-auth and
#            an authenticated port.
#
# Host port map (proxy):
#   11080 -> SOCKS5, no auth
#   11081 -> SOCKS5, user "test" / pass "secret"
#   13128 -> HTTP CONNECT, no auth
#   13129 -> HTTP CONNECT, user "test" / pass "secret" (Basic)
#
# Then run the (ignored) live tests against them:
#
#   ./tests/proxy.sh up
#   cargo test --test proxy -- --ignored
#
# Remove the containers with `./tests/proxy.sh down`.

set -eu

NET="io-net-std-tests"
ECHO="io-net-std-echo"
PROXY="io-net-std-proxy"
BANNER="io-net-std-tunnel-ok"
PROXY_IMAGE="3proxy/3proxy:0.9.4"
ECHO_IMAGE="alpine/socat:latest"

docker rm -f "$ECHO" "$PROXY" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true

if [ "${1:-}" = "down" ]; then
    exit 0
fi

docker network create "$NET" >/dev/null

# Target: greet every connection with the banner, then close. The network
# alias "echo" is the name the proxy resolves.
docker run -d --name "$ECHO" --rm --network "$NET" --network-alias echo \
    "$ECHO_IMAGE" \
    TCP-LISTEN:7,fork,reuseaddr "SYSTEM:echo ${BANNER}" >/dev/null

# 3proxy config: a no-auth section, then an authenticated one; each service
# snapshots the auth state above it. `proxy` serves HTTP, CONNECT included.
# 127.0.0.11 is Docker's embedded DNS, resolving the "echo" alias.
CONFIG=$(mktemp)
trap 'rm -f "$CONFIG"' EXIT
cat > "$CONFIG" <<'CFG'
nserver 127.0.0.11
nscache 4096
timeouts 1 5 30 60 180 1800 15 60
auth none
socks -p1080
proxy -p3128
users test:CL:secret
auth strong
allow test
socks -p1081
proxy -p3129
CFG
chmod 644 "$CONFIG"

docker run -d --name "$PROXY" --rm --network "$NET" \
    -v "${CONFIG}:/usr/local/3proxy/conf/3proxy.cfg:ro" \
    -p 11080:1080 -p 11081:1081 -p 13128:3128 -p 13129:3129 \
    "$PROXY_IMAGE" >/dev/null

for port in 11080 11081 13128 13129; do
    ready=""
    for _ in $(seq 1 30); do
        if (echo > "/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 1
    done
    if [ -z "$ready" ]; then
        echo "proxy port ${port} never came up" >&2
        docker logs "$PROXY" >&2 || true
        exit 1
    fi
done

echo "proxy ready:"
echo "  socks5://127.0.0.1:11080              (no auth)"
echo "  socks5://test:secret@127.0.0.1:11081"
echo "  http://127.0.0.1:13128                (no auth)"
echo "  http://test:secret@127.0.0.1:13129"
echo "  target banner \"${BANNER}\" via echo:7"
