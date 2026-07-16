package nginx

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type dockerNginxRunner struct {
	dir     string
	corrupt bool
	reloads int
}

func (r *dockerNginxRunner) Run(ctx context.Context, command []string) (string, error) {
	if command[0] == "reload" {
		r.reloads++
		return "", nil
	}
	if r.corrupt {
		r.corrupt = false
		if err := os.WriteFile(filepath.Join(r.dir, "stream.conf"), []byte("this is not nginx;\n"), 0o640); err != nil {
			return "", err
		}
	}
	args := []string{"run", "--rm", "--entrypoint", "nginx", "--mount", fmt.Sprintf("type=bind,src=%s,dst=%s", r.dir, r.dir), "nginx:1.27-alpine", "-c", filepath.Join(r.dir, "nginx.conf"), "-t"}
	b, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return string(b), err
}
func (*dockerNginxRunner) MasterAlive() bool { return true }

func TestDockerNginxTransaction(t *testing.T) {
	if os.Getenv("RUN_NGINX_INTEGRATION") != "1" {
		t.Skip("set RUN_NGINX_INTEGRATION=1 with nginx:1.27-alpine available")
	}
	t.Run("real syntax success", func(t *testing.T) {
		dir := prepareDockerNginx(t)
		runner := &dockerNginxRunner{dir: dir}
		m, _ := NewManager(dir, []string{"test"}, []string{"reload"}, runner)
		m.postDelay = time.Millisecond
		ack := m.Apply(context.Background(), testConfig(), netip.Addr{})
		if !ack.OK {
			t.Fatalf("apply failed: %s", ack.Stderr)
		}
		if runner.reloads != 1 {
			t.Fatalf("reloads=%d", runner.reloads)
		}
	})
	t.Run("real syntax failure rolls back without reload", func(t *testing.T) {
		dir := prepareDockerNginx(t)
		streamPath, httpPath := filepath.Join(dir, "stream.conf"), filepath.Join(dir, "http.conf")
		os.WriteFile(streamPath, []byte("# old stream\n"), 0o640)
		os.WriteFile(httpPath, []byte("# old http\n"), 0o640)
		runner := &dockerNginxRunner{dir: dir, corrupt: true}
		m, _ := NewManager(dir, []string{"test"}, []string{"reload"}, runner)
		m.postDelay = time.Millisecond
		ack := m.Apply(context.Background(), testConfig(), netip.Addr{})
		if ack.OK || !strings.Contains(ack.Stderr, "nginx -t failed") {
			t.Fatalf("unexpected ack: %+v", ack)
		}
		if runner.reloads != 0 {
			t.Fatalf("reloads=%d", runner.reloads)
		}
		stream, _ := os.ReadFile(streamPath)
		httpConf, _ := os.ReadFile(httpPath)
		if string(stream) != "# old stream\n" || string(httpConf) != "# old http\n" {
			t.Fatal("old pair not restored")
		}
	})
}

func TestDockerTLSRelay(t *testing.T) {
	if os.Getenv("RUN_NGINX_RELAY_E2E") != "1" {
		t.Skip("set RUN_NGINX_RELAY_E2E=1 for the external TLS relay check")
	}
	dir := t.TempDir()
	c := testConfig()
	c.ClientAllowlist = []string{"0.0.0.0/0"}
	c.DomainAllowlist = []string{"example.com"}
	c.Resolver = []string{"1.1.1.1"}
	rendered, err := Render(c, netip.Addr{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "stream.conf"), rendered.Stream, 0o640); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "http.conf"), rendered.HTTP, 0o640); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("events {}\nstream { include %s; }\nhttp { include %s; }\n", filepath.Join(dir, "stream.conf"), filepath.Join(dir, "http.conf"))
	if err = os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("agh-relay-m5a-%d", time.Now().UnixNano())
	mount := fmt.Sprintf("type=bind,src=%s,dst=%s", dir, dir)
	run := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::443", "--entrypoint", "nginx", "--mount", mount, "nginx:1.27-alpine", "-c", filepath.Join(dir, "nginx.conf"), "-g", "daemon off;")
	if output, runErr := run.CombinedOutput(); runErr != nil {
		t.Fatalf("start nginx: %v: %s", runErr, output)
	}
	defer exec.Command("docker", "rm", "-f", name).Run()
	portOutput, err := exec.Command("docker", "port", name, "443/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	hostPort := strings.TrimSpace(string(portOutput))
	_, port, ok := strings.Cut(hostPort, ":")
	if !ok {
		t.Fatalf("unexpected docker port: %q", hostPort)
	}
	url := "https://example.com:" + port + "/"
	resolve := "example.com:" + port + ":127.0.0.1"
	var output []byte
	for attempt := 0; attempt < 3; attempt++ {
		output, err = exec.Command("curl", "-fsS", "--noproxy", "example.com", "--connect-timeout", "3", "--max-time", "10", "--resolve", resolve, "-o", "/dev/null", url).CombinedOutput()
		if err == nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
	access, _ := os.ReadFile(filepath.Join(dir, "stream-access.log"))
	t.Fatalf("TLS relay failed: %v: %s\ncontainer logs:\n%s\naccess log:\n%s", err, output, logs, access)
}

func TestDockerHTTPRelayPrivacyAndHostAllowlist(t *testing.T) {
	if os.Getenv("RUN_NGINX_HTTP_E2E") != "1" {
		t.Skip("set RUN_NGINX_HTTP_E2E=1 for the HTTP relay acceptance test")
	}
	network := fmt.Sprintf("agh-relay-m5b-%d", time.Now().UnixNano())
	if output, err := exec.Command("docker", "network", "create", "--subnet", "172.29.250.0/24", network).CombinedOutput(); err != nil {
		t.Fatalf("create network: %v: %s", err, output)
	}
	defer exec.Command("docker", "network", "rm", network).Run()
	originDir := t.TempDir()
	originConfig := fmt.Sprintf("events {}\nhttp {\n log_format capture '$http_x_forwarded_for|$http_x_real_ip|$remote_addr|$request_uri';\n access_log %s capture;\n server { listen 80; location / { return 200 'ok\\n'; } }\n}\n", filepath.Join(originDir, "origin.log"))
	if err := os.WriteFile(filepath.Join(originDir, "nginx.conf"), []byte(originConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	originName := network + "-origin"
	originMount := fmt.Sprintf("type=bind,src=%s,dst=%s", originDir, originDir)
	if output, err := exec.Command("docker", "run", "-d", "--rm", "--name", originName, "--network", network, "--ip", "172.29.250.10", "--entrypoint", "nginx", "--mount", originMount, "nginx:1.27-alpine", "-c", filepath.Join(originDir, "nginx.conf"), "-g", "daemon off;").CombinedOutput(); err != nil {
		t.Fatalf("start origin: %v: %s", err, output)
	}
	defer exec.Command("docker", "rm", "-f", originName).Run()
	domain := "172-29-250-10.sslip.io"
	relayDir := t.TempDir()
	c := testConfig()
	c.Listen.HTTPPort = 80
	c.ClientAllowlist = []string{"0.0.0.0/0"}
	c.DomainAllowlist = []string{domain}
	c.Resolver = []string{"1.1.1.1"}
	rendered, err := Render(c, netip.Addr{}, relayDir, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(relayDir, "stream.conf"), rendered.Stream, 0o640); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(relayDir, "http.conf"), rendered.HTTP, 0o640); err != nil {
		t.Fatal(err)
	}
	relayConfig := fmt.Sprintf("events {}\nstream { include %s; }\nhttp { include %s; }\n", filepath.Join(relayDir, "stream.conf"), filepath.Join(relayDir, "http.conf"))
	if err = os.WriteFile(filepath.Join(relayDir, "nginx.conf"), []byte(relayConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	relayName := network + "-relay"
	relayMount := fmt.Sprintf("type=bind,src=%s,dst=%s", relayDir, relayDir)
	if output, err := exec.Command("docker", "run", "-d", "--rm", "--name", relayName, "--network", network, "-p", "127.0.0.1::80", "--entrypoint", "nginx", "--mount", relayMount, "nginx:1.27-alpine", "-c", filepath.Join(relayDir, "nginx.conf"), "-g", "daemon off;").CombinedOutput(); err != nil {
		t.Fatalf("start relay: %v: %s", err, output)
	}
	relayRunning := true
	defer func() {
		if relayRunning {
			_ = exec.Command("docker", "rm", "-f", relayName).Run()
		}
	}()
	portOutput, err := exec.Command("docker", "port", relayName, "80/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	hostPort := strings.TrimSpace(string(portOutput))
	_, port, ok := strings.Cut(hostPort, ":")
	if !ok {
		t.Fatalf("unexpected docker port: %q", hostPort)
	}
	url := "http://127.0.0.1:" + port + "/private?token=m5b-secret"
	var body []byte
	for attempt := 0; attempt < 5; attempt++ {
		body, err = exec.Command("curl", "-fsS", "--noproxy", "*", "--connect-timeout", "2", "--max-time", "10", "-H", "Host: "+domain, url).CombinedOutput()
		if err == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err != nil {
		logs, _ := exec.Command("docker", "logs", relayName).CombinedOutput()
		t.Fatalf("allowed Host failed: %v: %s\n%s", err, body, logs)
	}
	if string(body) != "ok\n" {
		t.Fatalf("unexpected origin response: %q", body)
	}
	_, evilErr := exec.Command("curl", "-sS", "--noproxy", "*", "--connect-timeout", "2", "--max-time", "5", "-H", "Host: evil.example", "http://127.0.0.1:"+port+"/").CombinedOutput()
	if evilErr == nil {
		t.Fatal("evil Host was not closed with nginx 444")
	}
	if output, err := exec.Command("docker", "stop", "-t", "2", relayName).CombinedOutput(); err != nil {
		t.Fatalf("stop relay: %v: %s", err, output)
	}
	relayRunning = false
	if output, err := exec.Command("docker", "stop", "-t", "2", originName).CombinedOutput(); err != nil {
		t.Fatalf("stop origin: %v: %s", err, output)
	}
	originLog, err := os.ReadFile(filepath.Join(originDir, "origin.log"))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(strings.TrimSpace(string(originLog)), "|")
	if len(fields) != 4 {
		t.Fatalf("unexpected origin log: %q", originLog)
	}
	if fields[0] != "-" || fields[1] != "-" {
		t.Fatalf("origin received client-IP forwarding headers: %q", originLog)
	}
	relayLog, err := os.ReadFile(filepath.Join(relayDir, "http-access.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(relayLog), "m5b-secret") || strings.Contains(string(relayLog), "/private") {
		t.Fatalf("relay log leaked URI/query: %s", relayLog)
	}
	if !strings.Contains(string(relayLog), "|444|") {
		t.Fatalf("evil Host 444 missing from relay log: %s", relayLog)
	}
}

func prepareDockerNginx(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	config := fmt.Sprintf("events {}\nstream { include %s; }\nhttp { include %s; }\n", filepath.Join(dir, "stream.conf"), filepath.Join(dir, "http.conf"))
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}
