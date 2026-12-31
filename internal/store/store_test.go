package store

import (
	"path/filepath"
	"slices"
	"testing"
)

// The two drivers take their options in different forms, and an option that is
// misspelled is ignored without an error.
func TestDriverOptions(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for pragma, want := range map[string]string{"busy_timeout": "5000", "journal_mode": "wal", "synchronous": "1", "foreign_keys": "1"} {
		var got string
		if err := s.db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %q, want %q (%v)", pragma, got, want, err)
		}
	}
}

func TestFrequentAuditEntriesAreCapped(t *testing.T) {
	defer func(n int) { maxFrequent = n }(maxFrequent)
	maxFrequent = 3
	s, err := Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, event := range []string{"added user", EventLoginFailed, EventAppOpened, "changed app", EventAccessDenied, EventConfirmFailed, EventLoginFailed} {
		if err := s.Audit(event, "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // the second time there is nothing left to remove
		if err := s.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	log, err := s.AuditLog(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range log {
		got = append(got, e.Event)
	}
	want := []string{EventLoginFailed, EventConfirmFailed, EventAccessDenied, "changed app", "added user"}
	if !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
}
