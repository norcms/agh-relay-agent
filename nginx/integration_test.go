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

func prepareDockerNginx(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	config := fmt.Sprintf("events {}\nstream { include %s; }\nhttp { include %s; }\n", filepath.Join(dir, "stream.conf"), filepath.Join(dir, "http.conf"))
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}
