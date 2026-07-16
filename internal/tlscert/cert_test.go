package tlscert

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateStableAndDoesNotRotateCorruptIdentity(t *testing.T) {
	dir := t.TempDir()
	_, first, err := LoadOrCreate(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := LoadOrCreate(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("persistent identity rotated")
	}
	if err = os.WriteFile(filepath.Join(dir, "control.crt"), []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err = LoadOrCreate(dir, "127.0.0.1"); err == nil {
		t.Fatal("corrupt existing identity was silently rotated")
	}
}
