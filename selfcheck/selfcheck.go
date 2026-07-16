// Package selfcheck runs local relay safety and readiness checks.
package selfcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/norcms/agh-relay-agent/proto"
)

const (
	StatusOK       = "ok"
	StatusWarning  = "warning"
	StatusCritical = "critical"
)

// Resolver is injectable so DNS-loop detection is deterministic in tests.
type Resolver interface {
	LookupHost(ctx context.Context, resolver, host string) ([]netip.Addr, error)
}

// Command runs a local command and returns its combined output.
type Command func(context.Context, ...string) (string, error)

// Inputs contains the last platform configuration plus local integration
// details.  A zero Applied value means installer preflight mode.
type Inputs struct {
	Applied       *proto.ConfigApply
	LearnedSource netip.Addr
	LocalAddrs    []netip.Addr
	Resolver      Resolver
	Command       Command
	Dial          func(context.Context, string, string) (net.Conn, error)
	NginxConfig   string
	StreamInclude string
	ClockSkew     *time.Duration
}

// Run executes M5a safety checks.  Critical results must prevent or stop relay
// service, while warnings remain actionable diagnostics.
func Run(ctx context.Context, in Inputs) proto.SelfcheckResult {
	if in.Resolver == nil {
		in.Resolver = NetResolver{}
	}
	if in.Command == nil {
		in.Command = ExecCommand
	}
	if in.Dial == nil {
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		in.Dial = dialer.DialContext
	}
	checks := []proto.SelfcheckCheck{}
	add := func(name, status, message string) {
		checks = append(checks, proto.SelfcheckCheck{Name: name, Status: status, Message: message})
	}

	versionOut, err := in.Command(ctx, "nginx", "-V")
	if err != nil {
		add("nginx", StatusCritical, strings.TrimSpace(versionOut+" "+err.Error()))
	} else {
		add("nginx", StatusOK, firstLine(versionOut))
		if hasStreamModules(versionOut) {
			add("nginx_stream", StatusOK, "stream and ssl_preread modules available")
		} else {
			add("nginx_stream", StatusCritical, "nginx -V must include --with-stream and --with-stream_ssl_preread_module")
		}
	}

	expectedInclude := in.StreamInclude
	if expectedInclude == "" {
		expectedInclude = "/etc/nginx/agh-relay"
	}
	expectedInclude = filepath.Join(expectedInclude, "stream.conf")
	var effectiveConfig []byte
	var configErr error
	if in.NginxConfig != "" {
		effectiveConfig, configErr = os.ReadFile(in.NginxConfig)
	} else {
		var output string
		output, configErr = in.Command(ctx, "nginx", "-T")
		effectiveConfig = []byte(output)
	}
	if configErr != nil {
		add("nginx_stream_block", StatusCritical, configErr.Error())
	} else if regexp.MustCompile(`(?m)^\s*stream\s*\{`).Match(effectiveConfig) && strings.Contains(string(effectiveConfig), expectedInclude) {
		add("nginx_stream_block", StatusOK, "stream include configured")
	} else {
		add("nginx_stream_block", StatusCritical, "nginx.conf needs a top-level stream{} block including "+expectedInclude)
	}

	if in.Applied == nil {
		add("relay_policy", StatusWarning, "no platform configuration has been applied; DNS-loop and allowlist checks deferred")
	} else {
		c := in.Applied
		allowOK := len(c.ClientAllowlist) > 0 || c.AutoAllowControlSource && in.LearnedSource.IsValid()
		if allowOK {
			add("client_allowlist", StatusOK, "relay source allowlist is non-empty")
		} else {
			add("client_allowlist", StatusCritical, "allowlist is empty and control source was not learned")
		}
		if len(c.Resolver) == 0 {
			add("resolver", StatusCritical, "resolver is empty")
		} else {
			resolver := c.Resolver[0]
			if _, lookupErr := in.Resolver.LookupHost(ctx, resolver, "example.com"); lookupErr != nil {
				add("resolver", StatusCritical, lookupErr.Error())
			} else {
				add("resolver", StatusOK, "public lookup succeeded")
			}
			if len(c.DomainAllowlist) == 0 {
				add("dns_loop", StatusCritical, "domain allowlist is empty")
			} else if resolved, lookupErr := in.Resolver.LookupHost(ctx, resolver, strings.TrimPrefix(c.DomainAllowlist[0], ".")); lookupErr != nil {
				add("dns_loop", StatusCritical, lookupErr.Error())
			} else if overlap(resolved, in.LocalAddrs) {
				add("dns_loop", StatusCritical, "resolver returned this relay's local IP; refusing a recursive relay loop")
			} else {
				add("dns_loop", StatusOK, "relay target does not resolve to a local IP")
			}
		}
		ports := []uint16{c.Listen.HTTPSPort}
		if c.Listen.HTTPPort != 0 && c.Listen.HTTPPort != c.Listen.HTTPSPort {
			ports = append(ports, c.Listen.HTTPPort)
		}
		for _, port := range ports {
			if port == 0 {
				continue
			}
			ln, listenErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if listenErr == nil {
				_ = ln.Close()
				add(fmt.Sprintf("tcp_%d", port), StatusOK, "port is available before nginx apply")
			} else {
				if portOwnedByNginx(port) {
					add(fmt.Sprintf("tcp_%d", port), StatusOK, "port is owned by nginx")
				} else {
					add(fmt.Sprintf("tcp_%d", port), StatusCritical, "port is occupied and nginx ownership was not confirmed")
				}
			}
		}
		if c.Listen.HTTPPort != 0 {
			portText := regexp.QuoteMeta(fmt.Sprint(c.Listen.HTTPPort))
			listenPattern := regexp.MustCompile(`(?m)^\s*listen\s+(?:\[[^]]+\]:|[^;\s]*:)?` + portText + `\s+[^;]*default_server[^;]*;`)
			matches := listenPattern.FindAll(effectiveConfig, -1)
			expected := 1
			if strings.Contains(string(effectiveConfig), fmt.Sprintf("listen [::]:%d default_server;", c.Listen.HTTPPort)) {
				expected = 2
			}
			if len(matches) == 0 {
				add("http_default_server", StatusWarning, "HTTP relay default_server is not active yet")
			} else if len(matches) > expected {
				add("http_default_server", StatusWarning, "another HTTP default_server may intercept relay traffic")
			} else {
				add("http_default_server", StatusOK, "HTTP relay owns the expected default_server listeners")
			}
		}
		if len(c.DomainAllowlist) > 0 {
			host := strings.TrimPrefix(c.DomainAllowlist[0], ".")
			for _, port := range []string{"443", "80"} {
				conn, dialErr := in.Dial(ctx, "tcp", net.JoinHostPort(host, port))
				if dialErr != nil {
					add("outbound_tcp_"+port, StatusWarning, dialErr.Error())
				} else {
					_ = conn.Close()
					add("outbound_tcp_"+port, StatusOK, "reachable")
				}
			}
		}
	}

	if runtime.GOOS == "linux" {
		output, ruleErr := in.Command(ctx, "iptables", "-C", "INPUT", "-p", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable")
		if ruleErr != nil {
			add("udp_443_reject", StatusWarning, strings.TrimSpace(output+" UDP 443 REJECT rule not confirmed"))
		} else {
			add("udp_443_reject", StatusOK, "IPv4 UDP 443 is rejected")
		}
		output, ruleErr = in.Command(ctx, "ip6tables", "-C", "INPUT", "-p", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable")
		if ruleErr != nil {
			add("udp6_443_reject", StatusWarning, strings.TrimSpace(output+" IPv6 UDP 443 REJECT rule not confirmed"))
		} else {
			add("udp6_443_reject", StatusOK, "IPv6 UDP 443 is rejected")
		}
	}
	if in.ClockSkew != nil {
		skew := *in.ClockSkew
		if skew < 0 {
			skew = -skew
		}
		if skew > 2*time.Minute {
			add("clock_skew", StatusWarning, fmt.Sprintf("platform clock differs by %s", skew.Round(time.Second)))
		} else {
			add("clock_skew", StatusOK, "platform clock is within two minutes")
		}
	}

	result := proto.SelfcheckResult{Checks: checks}
	for _, check := range checks {
		if check.Status == StatusCritical {
			result.Critical = true
			break
		}
	}

	return result
}

// NetResolver queries one explicitly configured DNS resolver.
type NetResolver struct{}

func (NetResolver) LookupHost(ctx context.Context, resolver, host string) ([]netip.Addr, error) {
	server := resolver
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", server)
	}}
	values, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	result := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		result = append(result, value.Unmap())
	}

	return result, nil
}

func ExecCommand(ctx context.Context, command ...string) (string, error) {
	if len(command) == 0 {
		return "", errors.New("empty command")
	}
	b, err := exec.CommandContext(ctx, command[0], command[1:]...).CombinedOutput()

	return string(b), err
}

func LocalAddresses() []netip.Addr {
	interfaces, _ := net.Interfaces()
	var result []netip.Addr
	for _, iface := range interfaces {
		values, _ := iface.Addrs()
		for _, value := range values {
			prefix, err := netip.ParsePrefix(value.String())
			if err == nil {
				result = append(result, prefix.Addr().Unmap())
			}
		}
	}

	return result
}

func overlap(a, b []netip.Addr) bool {
	set := map[netip.Addr]struct{}{}
	for _, value := range b {
		set[value.Unmap()] = struct{}{}
	}
	for _, value := range a {
		if _, ok := set[value.Unmap()]; ok {
			return true
		}
	}
	return false
}
func hasStreamModules(output string) bool {
	return strings.Contains(output, "--with-stream") && strings.Contains(output, "--with-stream_ssl_preread_module")
}
func firstLine(value string) string {
	value = strings.TrimSpace(value)
	if idx := strings.IndexByte(value, '\n'); idx >= 0 {
		return value[:idx]
	}
	return value
}

func portOwnedByNginx(port uint16) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	inodes := map[string]struct{}{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" {
				continue
			}
			parts := strings.Split(fields[1], ":")
			if len(parts) != 2 {
				continue
			}
			parsed, err := strconv.ParseUint(parts[1], 16, 16)
			if err == nil && uint16(parsed) == port {
				inodes[fields[9]] = struct{}{}
			}
		}
	}
	if len(inodes) == 0 {
		return false
	}
	processes, _ := os.ReadDir("/proc")
	for _, process := range processes {
		if _, err := strconv.Atoi(process.Name()); err != nil {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", process.Name(), "cmdline"))
		if err != nil || !strings.Contains(strings.ToLower(string(cmdline)), "nginx") {
			continue
		}
		fds, _ := os.ReadDir(filepath.Join("/proc", process.Name(), "fd"))
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc", process.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, ok := inodes[inode]; ok {
				return true
			}
		}
	}

	return false
}
