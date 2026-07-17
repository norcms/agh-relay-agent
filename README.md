# agh-relay-agent

Node-side relay agent for the Traffic Redirection Platform in the
[`norcms/AdGuardHome`](https://github.com/norcms/AdGuardHome) fork.

M9 provides a production WSS control server, safe token rotation, TCP `:443` SNI passthrough, and
optional plaintext `:80` Host-based relay.  It renders privacy-limited nginx
configuration, validates and reloads it
transactionally, rolls both managed includes back after failures, collects
Linux system/relay metrics, and runs fail-closed safety checks.

## Critical DNS-loop warning

**Never point the node's relay resolver at the AdGuard Home instance.**  AGH
can answer with this node's own address and create an infinite nginx proxy
loop.  M5a rejects such a configuration before apply and disables an active
relay if the hourly check detects it.  See [docs/DNS-LOOP.md](docs/DNS-LOOP.md).

## Install

Download and verify the installer itself; do not use `curl | sh`:

```sh
curl -fsSLO https://github.com/norcms/agh-relay-agent/releases/latest/download/install.sh
curl -fsSLO https://github.com/norcms/agh-relay-agent/releases/latest/download/SHA256SUMS
grep '  install.sh$' SHA256SUMS | sha256sum -c -
sudo sh install.sh --token 'aghrd_...' --listen '127.0.0.1:8443'
```

For a newly added platform node, use its one-time ten-minute enrollment
credential instead:

```sh
sudo sh install.sh \
  --enrollment-token 'aghrd_...' \
  --enrollment-expires '2026-07-17T12:34:56Z' \
  --listen '127.0.0.1:8443'
```

The installer independently verifies the binary and packaging assets, checks
nginx stream/SSL-preread support, backs up `nginx.conf`, installs stream and
HTTP-context includes, adds IPv4/IPv6 UDP 443 `REJECT` rules for fast QUIC
fallback, runs `nginx -t` and `--selfcheck`, then enables systemd.  Existing
custom `stream{}` or `http{}` layouts may require the printed manual include.
HTTP remains disabled until the platform sends a non-zero HTTP listener port.

Root is the default.  `--user USER` configures the systemd unit and a narrowly
scoped sudoers snippet for nginx test/reload commands; the user must already
exist.

## Local configuration

`/etc/agh-relay-agent/agent.yaml` contains only the local credential state,
control listener, and nginx integration points:

```yaml
current_token: "aghrd_..."
listen: "127.0.0.1:8443"
nginx:
  include_dir: /etc/nginx/agh-relay
  reload_cmd: ["nginx", "-s", "reload"]
  test_cmd: ["nginx", "-t"]
```

During a safe rotation the file temporarily also contains `pending_token`,
`pending_since`, and `pending_grace_hours`; enrollment uses
`enrollment_token` plus `enrollment_expires`.  Writes use a `0600` temporary
file and atomic rename.  Current remains accepted until pending has
successfully reconnected and been committed.  A failed or read-only write
leaves current usable.

All listener policy, resolvers, allowlists, domains, timeouts, and limits come
from the platform.  Bearer credentials are compared in constant time and are never
printed; `--print-config` redacts all of them.  The persistent self-signed control
certificate under `/etc/agh-relay-agent` provides a stable SHA-256 identity for
platform TOFU pinning.

The installer also installs `/etc/logrotate.d/agh-relay-agent`: access logs
rotate daily, retain fourteen compressed generations, and nginx reopens them
after rotation.

Useful diagnostics:

```sh
agh-relay-agent --version
agh-relay-agent --selfcheck
agh-relay-agent --print-config
```

## Transaction guarantees

Each generation validates the complete `stream.conf` and `http.conf` pair.
Validation failure triggers no reload and leaves both old files in place.
After a successful reload, the agent waits two seconds,
runs `nginx -t` again, verifies the nginx master process, and rolls both files
back plus reloads the previous configuration if the postcheck fails.

The stream template has two independent relay controls: source-IP allow/deny
and an SNI allowlist whose default routes to a local blackhole.  An empty source
allowlist is rejected unless the authenticated control source was learned.
The platform cannot send more than 500 domains.  Stream logs contain only
client, timestamp, protocol/status, byte counts, duration, SNI, and upstream;
nginx cannot see URLs or payloads on this TLS passthrough.

The optional HTTP relay is materially different because nginx can see all
plaintext request data.  It requires both source-IP and Host allowlists, rejects
local-address Host values to prevent loops, disables request/response
buffering, never logs the URI or query string, and does not add client-IP
forwarding headers.  See [docs/HTTP-PRIVACY.md](docs/HTTP-PRIVACY.md).

## Development

The nested standard-library-only `proto` module remains independently
versioned at `github.com/norcms/agh-relay-agent/proto`.  `cmd/mock-node` remains
available for AdGuard Home control-client integration tests and never touches
nginx.

```sh
go test -race ./...
go vet ./...
(cd proto && go test -race ./... && go vet ./...)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/agh-relay-agent
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./cmd/agh-relay-agent
```
