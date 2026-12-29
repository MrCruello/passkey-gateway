//go:build android || cgosqlite

package store

// Android ends apps that make system calls outside its list, and the pure Go
// SQLite makes some. The C version goes through Android's own C library. The
// cgosqlite tag runs the tests with it on other systems.
import _ "github.com/mattn/go-sqlite3"

const (
	driver  = "sqlite3"
	options = "?_busy_timeout=5000&_journal_mode=WAL&_synchronous=NORMAL&_foreign_keys=1&_txlock=immediate"
)
