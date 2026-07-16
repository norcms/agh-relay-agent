package selfcheck

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/norcms/agh-relay-agent/proto"
)

type fixedResolver struct{ values []netip.Addr }

func (r fixedResolver) LookupHost(context.Context, string, string) ([]netip.Addr, error) {
	return r.values, nil
}

func TestDNSLoopIsCritical(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(conf, []byte("stream { include /etc/nginx/agh-relay/stream.conf; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &proto.ConfigApply{Listen: proto.Listen{HTTPSPort: 443}, ClientAllowlist: []string{"10.0.0.0/8"}, DomainAllowlist: []string{"example.com"}, Resolver: []string{"1.1.1.1"}}
	result := Run(context.Background(), Inputs{Applied: c, LocalAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, Resolver: fixedResolver{[]netip.Addr{netip.MustParseAddr("192.0.2.10")}}, NginxConfig: conf, Command: func(context.Context, ...string) (string, error) {
		return "nginx version: nginx/1.26 --with-stream --with-stream_ssl_preread_module", nil
	}, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("offline") }})
	if !result.Critical {
		t.Fatal("DNS loop did not make result critical")
	}
	found := false
	for _, check := range result.Checks {
		if check.Name == "dns_loop" && check.Status == StatusCritical {
			found = true
		}
	}
	if !found {
		t.Fatalf("dns_loop critical missing: %+v", result.Checks)
	}
}
