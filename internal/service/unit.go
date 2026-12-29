package service

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

// The files that describe the service are made here for all systems, so that
// they can be tested on any of them.

const launchdLabel = "com.clearnetsky." + Name

// systemdUnit describes the service on Linux
func systemdUnit(exe string, args []string) string {
	// systemd expands % and $ in command lines
	quote := func(s string) string {
		return strings.NewReplacer("%", "%%", "$", "$$").Replace(strconv.Quote(s))
	}
	cmd := quote(exe)
	for _, a := range args {
		cmd += " " + quote(a)
	}
	return fmt.Sprintf(`[Unit]
Description=%s
Documentation=https://github.com/ClearNetSky/CNS-SOWA-SECURITY
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s
Restart=always
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`, DisplayName, cmd)
}

// launchdPlist describes the service on macOS
func launchdPlist(exe string, args []string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, s := range append([]string{exe}, args...) {
		b.WriteString("\t\t<string>")
		_ = xml.EscapeText(&b, []byte(s))
		b.WriteString("</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>
`)
	return b.String()
}
