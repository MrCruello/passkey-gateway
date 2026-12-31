package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func TestAdministratorNames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gateway")
	for _, name := range []string{"", " ", "ann\u202e", "ann\x07", strings.Repeat("x", 65)} {
		if _, err := Setup(dir, "https://auth.example.com", 7000, "127.0.0.1", name, makeDir); err == nil {
			t.Fatalf("setup accepted %q", name)
		}
	}
	if _, err := Setup(dir, "https://auth.example.com", 7000, "127.0.0.1", "Zoé", makeDir); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverAdmin(dir, "ann\u202e", "test"); err == nil {
		t.Error("recovery created an account with a hidden character")
	}
	for _, name := range []string{"Zoé", "ann"} {
		if _, err := RecoverAdmin(dir, name, "test"); err != nil {
			t.Errorf("recover %s: %v", name, err)
		}
	}
}

func TestSetupRefusesPlantedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gateway")
	plant := func(d string) error { // added while the folder is being prepared
		if err := makeDir(d); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(d, "gateway.db-wal"), []byte("x"), 0o600)
	}
	if _, err := Setup(dir, "https://auth.example.com", 7000, "127.0.0.1", "ann", plant); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("setup: %v", err)
	}
}
