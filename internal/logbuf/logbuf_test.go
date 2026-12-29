package logbuf

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailAndRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "app.log")
	var console bytes.Buffer
	l, err := New(&console, path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	fmt.Fprint(l, "first\nsec")
	fmt.Fprint(l, "ond\r\nunfinished")
	if got := l.Tail(10); len(got) != 2 || got[0] != "first" || got[1] != "second" {
		t.Fatalf("tail = %q", got)
	}
	if console.String() != "first\nsecond\r\nunfinished" {
		t.Errorf("console = %q", console.String())
	}
	fmt.Fprint(l, "\n")

	for i := 0; i < keepLines+5; i++ {
		fmt.Fprintf(l, "line %d\n", i)
	}
	got := l.Tail(0)
	if len(got) != keepLines || got[0] != "line 5" || got[keepLines-1] != fmt.Sprintf("line %d", keepLines+4) {
		t.Fatalf("ring: %d lines, %q … %q", len(got), got[0], got[len(got)-1])
	}
	if got := l.Tail(2); len(got) != 2 || got[1] != fmt.Sprintf("line %d", keepLines+4) {
		t.Fatalf("tail(2) = %q", got)
	}

	fill(t, l)
}

// fill writes more than the files may contain
func fill(t *testing.T, l *Log) {
	t.Helper()
	big := strings.Repeat("x", 1<<20) + "\n"
	for i := 0; i < 12; i++ {
		fmt.Fprint(l, big)
	}
	for _, p := range []string{l.path, l.path + ".1"} {
		st, err := os.Stat(p)
		if err != nil {
			t.Error(err)
		} else if st.Size() > maxFileSize || st.Size() < 1<<20 {
			t.Errorf("%s: size %d", p, st.Size())
		}
	}
}

// The service has the file open while it waits until the window is closed.
// Windows does not rename such a file.
func TestRotationOfSharedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	service, err := New(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	window, err := New(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	defer window.Close()
	fill(t, window)
}
