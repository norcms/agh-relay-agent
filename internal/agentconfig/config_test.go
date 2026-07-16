package agentconfig

import (
	"strings"
	"testing"
)

func TestDecodeStrictAndRedacted(t *testing.T) {
	c, err := Decode(strings.NewReader("token: aghrd_secret\nlisten: 127.0.0.1:8443\nnginx:\n  include_dir: /etc/nginx/agh-relay\n  reload_cmd: [nginx, -s, reload]\n  test_cmd: [nginx, -t]\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := RedactedYAML(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "aghrd_secret") || !strings.Contains(string(b), "<redacted>") {
		t.Fatalf("token leak: %s", b)
	}
}
func TestDecodeRejectsUnknownField(t *testing.T) {
	_, err := Decode(strings.NewReader("token: x\nlisten: y\nextra: z\nnginx:\n  include_dir: x\n  reload_cmd: [x]\n  test_cmd: [x]\n"))
	if err == nil {
		t.Fatal("accepted unknown field")
	}
}
