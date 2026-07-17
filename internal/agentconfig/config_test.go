package agentconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	if c.CurrentToken != "aghrd_secret" || c.Token != "" {
		t.Fatalf("legacy token was not migrated in memory: %+v", c)
	}
	if strings.Contains(string(b), "aghrd_secret") || !strings.Contains(string(b), "<redacted>") {
		t.Fatalf("token leak: %s", b)
	}
}

func TestStoreRotationSurvivesReloadAndCommit(t *testing.T) {
	path := writeConfig(t, 0o600)
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err = store.Rotate("aghrd_pending", now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	reloaded, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := reloaded.Authenticate("aghrd_current", now); !ok {
		t.Fatal("current token stopped working while pending")
	}
	if ok, _ := reloaded.Authenticate("aghrd_pending", now); !ok {
		t.Fatal("pending token was not recovered")
	}
	if err = reloaded.Commit(); err != nil {
		t.Fatal(err)
	}
	if ok, _ := reloaded.Authenticate("aghrd_current", now); ok {
		t.Fatal("old token still accepted after commit")
	}
	if ok, _ := reloaded.Authenticate("aghrd_pending", now); !ok {
		t.Fatal("pending token was not promoted")
	}
}

func TestStoreReadOnlyRotationKeepsCurrentToken(t *testing.T) {
	path := writeConfig(t, 0o400)
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Rotate("aghrd_pending", time.Now(), time.Hour); err == nil {
		t.Fatal("rotation unexpectedly wrote read-only agent.yaml")
	}
	if ok, _ := store.Authenticate("aghrd_current", time.Now()); !ok {
		t.Fatal("failed rotation invalidated current token")
	}
}

func TestStoreRejectsExpiredPendingWhenExpiryCannotBePersisted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	pendingSince := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	content := "current_token: aghrd_current\npending_token: aghrd_pending\npending_since: " + pendingSince.Format(time.RFC3339) + "\npending_grace_hours: 1\nlisten: 127.0.0.1:8443\nnginx:\n  include_dir: /tmp/nginx\n  reload_cmd: [nginx, -s, reload]\n  test_cmd: [nginx, -t]\n"
	if err := os.WriteFile(path, []byte(content), 0o400); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.Authenticate("aghrd_pending", time.Now()); ok {
		t.Fatal("expired pending token accepted after persistence failure")
	}
	if ok, _ := store.Authenticate("aghrd_current", time.Now()); !ok {
		t.Fatal("expiry persistence failure invalidated current token")
	}
}

func TestStoreExpiresPendingAndEnrollmentIndependently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	expired := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	pendingSince := expired.Add(-24 * time.Hour)
	content := "current_token: aghrd_current\npending_token: aghrd_pending\npending_since: " + pendingSince.Format(time.RFC3339) + "\npending_grace_hours: 24\nenrollment_token: aghrd_enroll\nenrollment_expires: " + expired.Format(time.RFC3339) + "\nlisten: 127.0.0.1:8443\nnginx:\n  include_dir: /tmp/nginx\n  reload_cmd: [nginx, -s, reload]\n  test_cmd: [nginx, -t]\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Expire(time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.Authenticate("aghrd_pending", time.Now()); ok {
		t.Fatal("expired pending token accepted")
	}
	if ok, _ := store.Authenticate("aghrd_enroll", time.Now()); ok {
		t.Fatal("expired enrollment token accepted")
	}
	if ok, _ := store.Authenticate("aghrd_current", time.Now()); !ok {
		t.Fatal("independent expiry removed current token")
	}
}

func writeConfig(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.yaml")
	content := "current_token: aghrd_current\nlisten: 127.0.0.1:8443\nnginx:\n  include_dir: /tmp/nginx\n  reload_cmd: [nginx, -s, reload]\n  test_cmd: [nginx, -t]\n"
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}

	return path
}
func TestDecodeRejectsUnknownField(t *testing.T) {
	_, err := Decode(strings.NewReader("token: x\nlisten: y\nextra: z\nnginx:\n  include_dir: x\n  reload_cmd: [x]\n  test_cmd: [x]\n"))
	if err == nil {
		t.Fatal("accepted unknown field")
	}
}
