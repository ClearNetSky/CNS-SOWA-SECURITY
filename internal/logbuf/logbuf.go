// Package logbuf implements the application log: lines go to the console and
// to a size-limited file, and the most recent ones stay in memory for the web
// interface.
package logbuf

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	keepLines   = 1000
	maxFileSize = 5 << 20 // one older file of the same size is kept as *.1
)

// Log is an io.Writer for the standard logger
type Log struct {
	mu      sync.Mutex
	console io.Writer
	path    string
	file    *os.File
	size    int64

	lines   [keepLines]string
	next    int
	count   int
	partial []byte
}

// New creates a log. console may be nil (service mode); path may be empty.
func New(console io.Writer, path string) (*Log, error) {
	l := &Log{console: console, path: path}
	if path == "" {
		return l, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return l, err
	}
	return l, l.open()
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	l.file, l.size = f, 0
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
	return nil
}

// Write implements io.Writer. Problems with the file never stop the
// application, so errors are not reported.
func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.console != nil {
		_, _ = l.console.Write(p)
	}
	if l.file != nil {
		if l.size+int64(len(p)) > maxFileSize {
			l.rotate()
		}
		if l.file != nil {
			n, _ := l.file.Write(p)
			l.size += int64(n)
		}
	}
	l.partial = append(l.partial, p...)
	for {
		i := bytes.IndexByte(l.partial, '\n')
		if i < 0 {
			break
		}
		l.lines[l.next] = string(bytes.TrimRight(l.partial[:i], "\r"))
		l.next = (l.next + 1) % keepLines
		l.count = min(l.count+1, keepLines)
		l.partial = l.partial[i+1:]
	}
	if len(l.partial) == 0 {
		l.partial = nil // do not keep growing the same backing array
	}
	return len(p), nil
}

func (l *Log) rotate() {
	l.file.Close()
	l.file = nil
	older := l.path + ".1"
	_ = os.Remove(older)
	if os.Rename(l.path, older) != nil {
		// Windows does not rename a file that another program has open, like the
		// service that waits until this window is closed
		if data, err := os.ReadFile(l.path); err == nil {
			_ = os.WriteFile(older, data, 0640)
		}
		_ = os.Truncate(l.path, 0)
	}
	_ = l.open()
}

// Tail returns up to n of the most recent lines, oldest first
func (l *Log) Tail(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > l.count {
		n = l.count
	}
	out := make([]string, 0, n)
	for i := l.next - n; i < l.next; i++ {
		out = append(out, l.lines[(i+keepLines)%keepLines])
	}
	return out
}

// Path returns the log file ("" when logging to the console only)
func (l *Log) Path() string { return l.path }

// Close closes the file
func (l *Log) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
}
