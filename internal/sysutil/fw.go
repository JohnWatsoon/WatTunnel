package sysutil

import (
	"os/exec"
	"strings"
)

// FWKind returns "ufw", "firewalld", or "" if no supported host firewall is active.
func FWKind() string {
	if _, err := exec.LookPath("ufw"); err == nil {
		if out, _ := exec.Command("ufw", "status").Output(); strings.Contains(string(out), "Status: active") {
			return "ufw"
		}
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		if exec.Command("firewall-cmd", "--state").Run() == nil {
			return "firewalld"
		}
	}
	return ""
}

// FWOpenQuiet opens "443/tcp" style specs in ufw or firewalld without printing UI output.
func FWOpenQuiet(specs ...string) { fwQuiet(specs, []string{"allow"}, "--add-port=") }

// FWCloseQuiet removes the rules FWOpenQuiet made.
func FWCloseQuiet(specs ...string) { fwQuiet(specs, []string{"delete", "allow"}, "--remove-port=") }

func fwQuiet(specs, ufw []string, firewalld string) {
	if len(specs) == 0 {
		return
	}
	fw := FWKind()
	if fw == "" {
		return
	}
	for _, p := range specs {
		if fw == "ufw" {
			_ = exec.Command("ufw", append(append([]string{}, ufw...), p)...).Run()
		} else {
			_ = exec.Command("firewall-cmd", "-q", "--permanent", firewalld+strings.Replace(p, ":", "-", 1)).Run()
		}
	}
	if fw == "firewalld" {
		_ = exec.Command("firewall-cmd", "-q", "--reload").Run()
	}
}
