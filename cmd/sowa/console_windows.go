package main

import "golang.org/x/sys/windows"

// initConsole switches the console to UTF-8; otherwise the banner and
// non-English texts are garbled on many systems
func initConsole() {
	const utf8 = 65001
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleOutputCP")
	if proc.Find() == nil {
		_, _, _ = proc.Call(utf8)
	}
}
