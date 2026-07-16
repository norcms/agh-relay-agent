# HTTP relay privacy and safety

Port 80 traffic is plaintext.  Unlike the TCP 443 SNI passthrough, nginx can
see the full URL, query string, headers, cookies, and body while forwarding an
HTTP request.  Enable it only for services that genuinely need plaintext HTTP.

The generated configuration applies three protections:

1. source addresses must pass the same client allowlist as the TLS relay;
2. the Host header must match the platform domain allowlist, otherwise nginx
   closes the connection with status 444; and
3. Host values matching a local relay address are rejected to prevent a proxy
   loop.

The relay access log contains only client address, timestamp, status, response
bytes, duration, Host, and upstream address.  It never contains the request URI
or query string.  Request and response buffering are disabled so nginx does
not retain bodies on disk.

The template intentionally does not add client-IP forwarding headers.  The
M5b integration test sends traffic to an isolated origin and verifies those
headers are absent, while also confirming that a secret query value appears at
the origin but never in the relay access log.
