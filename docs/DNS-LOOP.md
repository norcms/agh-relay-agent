# Critical DNS-loop warning

The resolver sent to a relay node must be a public resolver that returns the
real origin addresses.  Never configure the relay resolver to use the AdGuard
Home instance that redirects traffic to the relay.

If the relay asks AdGuard Home to resolve an allowed SNI, AdGuard Home can
answer with the relay node's own address.  nginx then proxies the connection
back to itself repeatedly until file descriptors and connections are
exhausted.

The agent therefore resolves an allowed domain before every apply and during
its hourly self-check.  If any answer matches a local node address, the apply
is rejected as `CRITICAL`.  If an already-running relay later fails this check,
the agent replaces both managed includes with disabled placeholders and
reloads nginx fail-closed.

Use a public resolver such as `1.1.1.1`, `8.8.8.8`, or an independent recursive
resolver that cannot return the relay node as the redirect answer.
