package service

import (
	"encoding/xml"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A path with spaces, quotes and characters that have a meaning in the files
var (
	exe  = `/opt/S.O.W.A "Security"/sowa & co`
	args = []string{"--data", "/srv/100% мой $дом", "--no-browser"}
)

func TestInstallCommand(t *testing.T) {
	for _, c := range []struct {
		exe  string
		args []string
		want string
	}{
		{"/opt/sowa-security", nil, "sowa-security service install"},
		{"/opt/a b/sowa (1).exe", []string{"--data", "/srv/мой дом", "--dns-port=5353"}, `sowa" (1).exe" --data /srv/мой" дом" --dns-port=5353 service install`},
	} {
		_, got, _ := strings.Cut(strings.ReplaceAll(InstallCommand(c.exe, c.args), `.\`, "./"), "./")
		if got != c.want {
			t.Errorf("got %s, want %s", got, c.want)
		}
	}
	t.Setenv("SUDO_USER", "somebody") // root only for the program, not for the terminal
	if got := InstallCommand("/opt/sowa-security", nil); strings.HasPrefix(got, "sudo ") != (runtime.GOOS != "windows") {
		t.Errorf("started with sudo: %s", got)
	}
}

func TestSystemdUnit(t *testing.T) {
	unit := systemdUnit(exe, args)
	want := `ExecStart="/opt/S.O.W.A \"Security\"/sowa & co" "--data" "/srv/100%% мой $$дом" "--no-browser"`
	if !slices.Contains(strings.Split(unit, "\n"), want) {
		t.Errorf("missing %s in\n%s", want, unit)
	}
	for _, section := range []string{"[Unit]\n", "\n[Service]\n", "\n[Install]\n", "\nRestart=always\n"} {
		if !strings.Contains(unit, section) {
			t.Errorf("missing %q", section)
		}
	}
}

func TestLaunchdPlist(t *testing.T) {
	var doc struct {
		Label []string `xml:"dict>string"`
		Args  []string `xml:"dict>array>string"`
	}
	if err := xml.Unmarshal([]byte(launchdPlist(exe, args)), &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doc.Label, []string{launchdLabel}) || !slices.Equal(doc.Args, append([]string{exe}, args...)) {
		t.Errorf("got %q %q", doc.Label, doc.Args)
	}
}

func TestUnknownCommand(t *testing.T) {
	if _, err := Control("explode", exe, nil); err == nil || !strings.Contains(err.Error(), "install, uninstall") {
		t.Errorf("got %v", err)
	}
}
