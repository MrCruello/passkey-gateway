package gateway

import "os"

// LogFile keeps the current log and one older file of up to 10 MB each.
type LogFile struct {
	path string
	f    *os.File
	size int64
}

const maxLog = 10 << 20

func OpenLog(path string) (*LogFile, error) {
	l := &LogFile{path: path}
	return l, l.open()
}

func (l *LogFile) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, info.Size()
	return nil
}

// Write is called by one goroutine at a time; slog holds a lock around it.
func (l *LogFile) Write(p []byte) (int, error) {
	if l.size > maxLog {
		l.f.Close()
		os.Rename(l.path, l.path+".old")
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *LogFile) Close() error { return l.f.Close() }
