package service

import (
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const stopTimeout = 20 * time.Second

func explain(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return needAdmin()
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return errNotInstalled
	}
	return err
}

func needAdmin() error {
	return fmt.Errorf("%w: open the terminal with \"Run as administrator\"", errNeedAdmin)
}

// Permitted reports whether this process may install the service
func Permitted() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return needAdmin()
	}
	return nil
}

// open returns the service and a function that releases it
func open() (*mgr.Service, func(), error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, explain(err)
	}
	s, err := m.OpenService(Name)
	if err != nil {
		m.Disconnect()
		return nil, nil, explain(err)
	}
	return s, func() { s.Close(); m.Disconnect() }, nil
}

func install(exe string, args []string) error {
	m, err := mgr.Connect()
	if err != nil {
		return explain(err)
	}
	defer m.Disconnect()
	if _, command, err := lookup(Name); err == nil {
		if command != serviceCommand(exe, args) {
			return errOther(command)
		}
		return errInstalled
	}
	s, err := m.CreateService(Name, exe, mgr.Config{
		DisplayName:      DisplayName,
		Description:      Description,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "", // LocalSystem: DHCP and the DNS port need it
	}, args...)
	if err != nil {
		return explain(err)
	}
	defer s.Close()
	// Restart after a crash: without DNS the whole network is offline
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400)
	// A service cannot show the "allow access" question of the firewall
	if err := firewall("add", "rule", "name="+DisplayName, "dir=in", "action=allow",
		"program="+exe, "enable=yes", "profile=private,domain"); err != nil {
		fmt.Printf("Warning: the Windows Firewall rule was not created (%v). Other devices may not reach this computer.\n", err)
	}
	return explain(s.Start())
}

func firewall(action string, args ...string) error {
	out, err := exec.Command("netsh", append([]string{"advfirewall", "firewall", action}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func uninstall() error {
	s, release, err := open()
	if err != nil {
		return err
	}
	defer release()
	_ = stopAndWait(s)
	if err := s.Delete(); err != nil {
		return explain(err)
	}
	_ = firewall("delete", "rule", "name="+DisplayName)
	return nil
}

func start() error {
	s, release, err := open()
	if err != nil {
		return err
	}
	defer release()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return explain(err)
	}
	return nil
}

func stop() error {
	s, release, err := open()
	if err != nil {
		return err
	}
	defer release()
	return stopAndWait(s)
}

func stopAndWait(s *mgr.Service) error {
	if _, err := s.Control(svc.Stop); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		return explain(err)
	}
	for deadline := time.Now().Add(stopTimeout); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return explain(err)
		}
	}
	return errors.New("the service did not stop in time")
}

func status() (string, error) {
	st, _, err := lookup(Name)
	switch {
	case errors.Is(err, errNotInstalled):
		return "Not installed.", nil
	case err != nil:
		return "", err
	}
	switch st.State {
	case svc.Running:
		return fmt.Sprintf("Running (process %d).", st.ProcessId), nil
	case svc.StartPending:
		return "Starting.", nil
	case svc.StopPending:
		return "Stopping.", nil
	}
	return "Installed, but not running.", nil
}

// lookup returns the state of a service and the command it runs. That needs no
// administrator rights.
func lookup(service string) (state svc.Status, command string, err error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return state, "", explain(err)
	}
	defer windows.CloseServiceHandle(h)
	name, err := windows.UTF16PtrFromString(service)
	if err != nil {
		return state, "", err
	}
	sh, err := windows.OpenService(h, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return state, "", explain(err)
	}
	s := &mgr.Service{Name: service, Handle: sh}
	defer s.Close()
	if state, err = s.Query(); err != nil {
		return state, "", explain(err)
	}
	c, err := s.Config()
	return state, c.BinaryPathName, explain(err)
}

// commandLine joins arguments like CreateService does
func commandLine(args ...string) string {
	escaped := make([]string, len(args))
	for i, a := range args {
		escaped[i] = windows.EscapeArg(a)
	}
	return strings.Join(escaped, " ")
}

// serviceCommand is what the service manager runs after install
func serviceCommand(exe string, args []string) string {
	return commandLine(exe) + " " + commandLine(args...)
}

// Handover installs or starts the service, which waits until the program in the
// window has ended. Windows asks the person in front of this computer for the
// permission.
func Handover(exe string, args []string) error {
	command := "install"
	state, runs, err := lookup(Name)
	switch {
	case errors.Is(err, errNotInstalled):
	case err != nil:
		return err
	case runs != serviceCommand(exe, args):
		return errOther(runs)
	case state.State == svc.Running:
		return nil
	default:
		command = "start"
	}
	err = execute("runas", exe, append(slices.Clone(args), "service", command))
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return errRefused
	}
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(stopTimeout); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if state, _, err := lookup(Name); err == nil && state.State == svc.Running {
			return nil
		}
	}
	return errors.New("the service was not installed")
}

// execute starts a program without a window. The verb "runas" gives it
// administrator rights, and it returns after the question of Windows.
func execute(verb, exe string, args []string) error {
	var text [3]*uint16
	for i, s := range []string{verb, exe, commandLine(args...)} {
		p, err := windows.UTF16PtrFromString(s)
		if err != nil {
			return err
		}
		text[i] = p
	}
	return windows.ShellExecute(0, text[0], text[1], text[2], nil, windows.SW_HIDE)
}

// Managed reports whether the process was started by the service manager
func Managed() bool {
	is, err := svc.IsWindowsService()
	return err == nil && is
}

// Background reports whether the program goes on without a window: as this
// service, or started by another one or by the task planner. Those run in
// session 0, where nobody sees a window.
func Background() bool {
	session := uint32(1)
	err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session)
	return err == nil && session == 0
}

type handler struct {
	r   Runner
	err error
}

// Execute implements svc.Handler
func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, state chan<- svc.Status) (bool, uint32) {
	state <- svc.Status{State: svc.StartPending, WaitHint: 30000}
	if h.err = h.r.Start(); h.err != nil {
		return true, 1
	}
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	state <- running
	for req := range requests {
		switch req.Cmd {
		case svc.Interrogate:
			state <- running
		case svc.Stop, svc.Shutdown:
			state <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopTimeout.Milliseconds())}
			h.r.Stop()
			return false, 0
		}
	}
	return false, 0
}

// Run runs the application under the control of the service manager
func Run(r Runner) error {
	h := &handler{r: r}
	if err := svc.Run(Name, h); err != nil {
		return err
	}
	return h.err
}
