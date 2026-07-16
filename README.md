# agh-relay-agent

Node-side relay agent for the Traffic Redirection Platform in the
[`norcms/AdGuardHome`](https://github.com/norcms/AdGuardHome) fork.

This repository is at milestone M4a.  It currently contains:

- the separately versioned, standard-library-only `proto` Go module; and
- `cmd/mock-node`, a WSS test server for the future AdGuard Home control
  client.

`mock-node` is **not a production relay agent**.  It never reads or changes
nginx configuration and relays no user traffic.  Production nginx integration,
self-checks, packaging, and installation are later milestones.

## Protocol module

The nested module is published independently:

```sh
go get github.com/norcms/agh-relay-agent/proto@v1.0.0
```

It has zero external dependencies so AdGuard Home can import the shared wire
types without inheriting the agent dependency graph.  The repository `go.work`
uses the local nested module during development.

## Run mock-node

Use a disposable node token; the mock requires bearer authentication but never
logs the token:

```sh
go run ./cmd/mock-node --token 'aghrd_test-only'
```

The server listens on `wss://127.0.0.1:18443/control`, creates a short-lived
self-signed development certificate, prints its SHA-256 fingerprint, answers
`hello` and `ping`, and emits fake `stats.push` messages every ten seconds.

Useful flags:

```text
--listen 127.0.0.1:18443
--stats-interval 10s
--version
```

## Checks

```sh
go test -race ./...
go vet ./...
(cd proto && go test -race ./... && go vet ./...)
```
