#!/bin/sh
set -eu

REPO="norcms/agh-relay-agent"
TOKEN=""
ENROLLMENT_TOKEN=""
ENROLLMENT_EXPIRES=""
LISTEN="127.0.0.1:8443"
RUN_USER="root"

usage() {
    echo "usage: sh install.sh (--token TOKEN | --enrollment-token TOKEN --enrollment-expires RFC3339) [--listen IP:PORT] [--user USER]" >&2
    exit 2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --token) [ "$#" -ge 2 ] || usage; TOKEN=$2; shift 2 ;;
        --enrollment-token) [ "$#" -ge 2 ] || usage; ENROLLMENT_TOKEN=$2; shift 2 ;;
        --enrollment-expires) [ "$#" -ge 2 ] || usage; ENROLLMENT_EXPIRES=$2; shift 2 ;;
        --listen) [ "$#" -ge 2 ] || usage; LISTEN=$2; shift 2 ;;
        --user) [ "$#" -ge 2 ] || usage; RUN_USER=$2; shift 2 ;;
        *) usage ;;
    esac
done

[ -n "$TOKEN" ] && [ -n "$ENROLLMENT_TOKEN" ] && usage
if [ -n "$TOKEN" ]; then
    CREDENTIAL_YAML="current_token: \"$TOKEN\""
elif [ -n "$ENROLLMENT_TOKEN" ] && [ -n "$ENROLLMENT_EXPIRES" ]; then
    CREDENTIAL_YAML="enrollment_token: \"$ENROLLMENT_TOKEN\"
enrollment_expires: \"$ENROLLMENT_EXPIRES\""
else
    usage
fi
case "${TOKEN}${ENROLLMENT_TOKEN}" in *[!A-Za-z0-9_-]*|'') echo "token contains invalid characters" >&2; exit 1;; esac
case "$ENROLLMENT_EXPIRES" in *[!A-Za-z0-9:+TZ.-]*) echo "enrollment expiry contains invalid characters" >&2; exit 1;; esac
case "$LISTEN" in *[!A-Za-z0-9.:[\]-]*|'') echo "listen address contains invalid characters" >&2; exit 1;; esac
[ "$(id -u)" -eq 0 ] || { echo "install.sh must run as root" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required" >&2; exit 1; }
command -v nginx >/dev/null 2>&1 || { echo "nginx is required" >&2; exit 1; }
NGINX_BIN=$(command -v nginx)

NGINX_V=$(nginx -V 2>&1)
echo "$NGINX_V" | grep -q -- '--with-stream' || { echo "nginx lacks stream support" >&2; exit 1; }
echo "$NGINX_V" | grep -q -- '--with-stream_ssl_preread_module' || { echo "nginx lacks ngx_stream_ssl_preread_module" >&2; exit 1; }

case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
BASE="https://github.com/$REPO/releases/latest/download"
BINARY="agh-relay-agent-linux-$ARCH"
curl -fsSLo "$TMP/$BINARY" "$BASE/$BINARY"
curl -fsSLo "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
curl -fsSLo "$TMP/agh-relay-agent.service" "$BASE/agh-relay-agent.service"
curl -fsSLo "$TMP/agh-relay-agent-firewall.service" "$BASE/agh-relay-agent-firewall.service"
curl -fsSLo "$TMP/agh-relay-agent-firewall" "$BASE/agh-relay-agent-firewall"
curl -fsSLo "$TMP/agh-relay-agent.logrotate" "$BASE/agh-relay-agent.logrotate"
(cd "$TMP" && grep -E "  ($BINARY|agh-relay-agent.service|agh-relay-agent-firewall.service|agh-relay-agent-firewall|agh-relay-agent.logrotate)\$" SHA256SUMS | sha256sum -c -)
install -m 0755 "$TMP/$BINARY" /usr/local/bin/agh-relay-agent

install -d -m 0700 -o "$RUN_USER" -g "$RUN_USER" /etc/agh-relay-agent
install -d -m 0750 -o "$RUN_USER" -g "$RUN_USER" /etc/nginx/agh-relay
umask 077
if [ "$RUN_USER" = root ]; then
    TEST_CMD="[\"$NGINX_BIN\", \"-t\"]"
    RELOAD_CMD="[\"$NGINX_BIN\", \"-s\", \"reload\"]"
else
    command -v sudo >/dev/null 2>&1 || { echo "sudo is required with --user" >&2; exit 1; }
    TEST_CMD="[\"sudo\", \"$NGINX_BIN\", \"-t\"]"
    RELOAD_CMD="[\"sudo\", \"$NGINX_BIN\", \"-s\", \"reload\"]"
fi
cat > /etc/agh-relay-agent/agent.yaml <<EOF
$CREDENTIAL_YAML
listen: "$LISTEN"
nginx:
  include_dir: /etc/nginx/agh-relay
  reload_cmd: $RELOAD_CMD
  test_cmd: $TEST_CMD
EOF
chown "$RUN_USER:$RUN_USER" /etc/agh-relay-agent/agent.yaml

cat > /etc/nginx/agh-relay/stream.conf <<'EOF'
# Installer preflight: referencing this variable confirms ssl_preread is loaded.
# Replaced transactionally after the first platform apply.
map $ssl_preread_server_name $agh_relay_module_check { default ""; }
EOF
printf '%s\n' '# HTTP relay disabled until the platform enables it.' > /etc/nginx/agh-relay/http.conf

CONF_PATH=$(echo "$NGINX_V" | sed -n 's/.*--conf-path=\([^ ]*\).*/\1/p')
[ -n "$CONF_PATH" ] || CONF_PATH=/etc/nginx/nginx.conf
cp -p "$CONF_PATH" "$CONF_PATH.agh-relay.bak.$(date +%Y%m%d%H%M%S)"
if nginx -T 2>&1 | grep -q '/etc/nginx/agh-relay/stream.conf'; then
    :
elif nginx -T 2>&1 | grep -Eq '^[[:space:]]*stream[[:space:]]*\{'; then
    echo "Existing stream{} found. Add this line inside it, then rerun:" >&2
    echo "    include /etc/nginx/agh-relay/stream.conf;" >&2
    exit 1
else
    cat >> "$CONF_PATH" <<'EOF'

# Added by agh-relay-agent. stream{} is top-level, not inside http{}.
stream {
    include /etc/nginx/agh-relay/stream.conf;
}
EOF
fi

if grep -Eq 'include[[:space:]]+/etc/nginx/conf\.d/\*\.conf;' "$CONF_PATH"; then
    install -d -m 0755 /etc/nginx/conf.d
    printf '%s\n' 'include /etc/nginx/agh-relay/http.conf;' > /etc/nginx/conf.d/agh-relay-agent.conf
elif nginx -T 2>&1 | grep -q '/etc/nginx/agh-relay/http.conf'; then
    :
else
    echo "Add this line inside nginx's http{} block, then rerun:" >&2
    echo "    include /etc/nginx/agh-relay/http.conf;" >&2
    exit 1
fi

if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || \
        iptables -A INPUT -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
else
    echo "WARNING: iptables missing; configure UDP 443 REJECT manually" >&2
fi
if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -C INPUT -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || \
        ip6tables -A INPUT -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable
else
    echo "WARNING: ip6tables missing; configure IPv6 UDP 443 REJECT manually" >&2
fi

install -m 0644 "$TMP/agh-relay-agent.service" /etc/systemd/system/agh-relay-agent.service
install -m 0644 "$TMP/agh-relay-agent-firewall.service" /etc/systemd/system/agh-relay-agent-firewall.service
install -d -m 0755 /usr/local/libexec
install -m 0755 "$TMP/agh-relay-agent-firewall" /usr/local/libexec/agh-relay-agent-firewall
install -m 0644 "$TMP/agh-relay-agent.logrotate" /etc/logrotate.d/agh-relay-agent

if [ "$RUN_USER" != root ]; then
    id "$RUN_USER" >/dev/null 2>&1 || { echo "user $RUN_USER does not exist" >&2; exit 1; }
    sed -i "s/^User=root$/User=$RUN_USER/; s/^Group=root$/Group=$RUN_USER/; s/^NoNewPrivileges=true$/NoNewPrivileges=false/" /etc/systemd/system/agh-relay-agent.service
    sed -i "s/create 0640 root adm/create 0640 $RUN_USER $RUN_USER/" /etc/logrotate.d/agh-relay-agent
    install -d -m 0750 /etc/sudoers.d
    cat > /etc/sudoers.d/agh-relay-agent <<EOF
$RUN_USER ALL=(root) NOPASSWD: $NGINX_BIN -t, $NGINX_BIN -s reload
EOF
    chmod 0440 /etc/sudoers.d/agh-relay-agent
fi

# CRITICAL: agent resolvers must be public. Never point a relay resolver at
# AdGuard Home; doing so can resolve a target back to this node and loop.
echo "CRITICAL DNS LOOP WARNING: platform relay resolvers must be public and must NEVER point to AdGuard Home." >&2
nginx -t
/usr/local/bin/agh-relay-agent --config /etc/agh-relay-agent/agent.yaml --selfcheck
systemctl daemon-reload
systemctl enable agh-relay-agent-firewall agh-relay-agent
systemctl start agh-relay-agent-firewall
systemctl start agh-relay-agent
echo "agh-relay-agent installed. Keep the displayed certificate fingerprint for TOFU approval."
