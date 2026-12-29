//go:build !android && !cgosqlite

package store

import _ "modernc.org/sqlite" // needs no C compiler

const (
	driver  = "sqlite"
	options = "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_txlock=immediate"
)
