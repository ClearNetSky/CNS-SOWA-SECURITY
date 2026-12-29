package service

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestLookup(t *testing.T) {
	// The service control manager itself needs this one, so it always runs
	state, command, err := lookup("RpcSs")
	if err != nil || state.State != svc.Running || !strings.Contains(strings.ToLower(command), "svchost") {
		t.Errorf("got %v %q %v", state, command, err)
	}
	if _, _, err := lookup("sowa-no-such-service"); !errors.Is(err, errNotInstalled) {
		t.Errorf("unknown service: %v", err)
	}
}

// TestShow is the program TestExecute starts: it writes its arguments to a file
func TestShow(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 {
		t.Skip("started by TestExecute")
	}
	part := os.Args[i+1] + ".part"
	if err := os.WriteFile(part, []byte(strings.Join(os.Args[i+2:], "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Rename(part, os.Args[i+1])
}

func TestExecute(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "мои аргументы.txt")
	args := []string{"--data", `C:\Program Files\S.O.W.A\`, `"quoted"`, "", "дом", "service", "install"}
	// "open" does the same as "runas" without asking for administrator rights
	if err := execute("open", exe, append([]string{"-test.run=^TestShow$", "--", file}, args...)); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if got, err = os.ReadFile(file); err == nil {
			break
		}
	}
	if want := strings.Join(args, "\n"); err != nil || string(got) != want {
		t.Errorf("got %q %v, want %q", got, err, want)
	}
	if err := execute("open", exe+".missing", nil); err == nil {
		t.Error("a missing program was started")
	}
}
