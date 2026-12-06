package mgr

// The web panel's console side (plan docs/handoff/PLAN-panel.md D1/D4/D6/D7): `wattun panel on|off|url|reset|
// 2fa|2fa-reset|status` and the Settings → Web panel screen. The panel itself is `wattun -panel FILE`
// (cmd/wattun/panel); this file only writes its config and unit, opens its port and prints how to reach it.

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/panel"
)

func panelConf() string    { return filepath.Join(P.Conf, "panel.conf") }
func panelUnit() string    { return P.Prefix + "-panel" }
func panelDataDir() string { return "/var/lib/" + P.Prefix + "/panel" }
func panelOn() bool        { return IsActive(panelUnit()) }

// panelCmd dispatches `wattun panel SUB`.
func panelCmd(args []string) int {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "on":
		dom := ""
		if len(args) > 2 && args[1] == "--domain" {
			dom = strings.ToLower(strings.TrimSpace(args[2]))
			if !panelDomainOK(dom) {
				return 2
			}
		}
		return b2i(panelEnable(dom))
	case "off":
		return b2i(panelDisable(len(args) > 1 && args[1] == "--forget"))
	case "url", "status", "":
		return b2i(panelShow(true))
	case "reset":
		return b2i(panelReset())
	case "2fa":
		return b2i(panel2FAEnroll())
	case "2fa-reset":
		return b2i(panel2FAReset())
	default:
		fmt.Fprintln(Stderr, "usage: wattun panel on [--domain NAME] | off [--forget] | url | status | reset | 2fa | 2fa-reset")
		return 2
	}
}

func randInt(lo, hi int) int {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)))
	return lo + int(n.Int64())
}

func randLetters(n int) string {
	const a = "abcdefghjkmnpqrstuvwxyz"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[randInt(0, len(a))]
	}
	return string(b)
}

// panelPickPort: random 20000-60000, free, and not a known x-ui/3x-ui default (plan D7).
func panelPickPort() int {
	avoid := map[int]bool{54321: true, 2053: true, 2083: true, 2087: true, 2096: true, 8443: true, 20000: true}
	for i := 0; i < 200; i++ {
		p := randInt(20000, 60001)
		if !avoid[p] && !portBusy(p, "tcp", false) {
			return p
		}
	}
	return randInt(20000, 60001)
}

// panelEnable writes the config on first use (random port, secret path, username and password, printed once),
// makes the certificate, writes and starts the unit, opens the port. Running it again keeps the credentials.
func panelEnable(domain string) bool {
	cfg, err := panel.LoadConfig(panelConf())
	pass := ""
	if err != nil {
		if _, statErr := os.Stat(panelConf()); statErr == nil {
			Err("Cannot read " + panelConf() + ": " + err.Error())
			return false
		}
		host, _ := os.Hostname()
		pass = panel.RandToken(15)
		h, herr := panel.HashPassword(pass)
		if herr != nil {
			Err("Could not hash the password: " + herr.Error())
			return false
		}
		cfg = &panel.Config{Port: panelPickPort(), Path: panel.RandToken(16), Title: orStr(host, "server"),
			User: randLetters(8), PassHash: h, ACMEAuto: true}
		_ = os.MkdirAll(P.Conf, 0o755)
		if err := cfg.SaveAs(panelConf()); err != nil {
			Err("Could not write " + panelConf() + ": " + err.Error())
			return false
		}
		if cfg, err = panel.LoadConfig(panelConf()); err != nil {
			Err(err.Error())
			return false
		}
	}
	if err := panel.EnsureCert(cfg.CertFile, cfg.KeyFile, panelIPs()); err != nil {
		Err("Could not make the certificate: " + err.Error())
		return false
	}
	if pass != "" { // first time: the address, then a real certificate for it before the credentials are shown
		if domain == "" && IsTTY && !NonInteractive && Confirm("Reach the panel by a domain name instead of this server's IP?", false) {
			if AskOK("Domain (its A record must point at "+orStr(publicIP(), "this server")+")", "", panelDomainOK) {
				domain = strings.ToLower(ReplyV)
			}
		}
		panelFirstCert(cfg, domain)
	}
	ud := unitDir()
	_ = os.MkdirAll(ud, 0o755)
	svc := "[Unit]\nDescription=WatTunnel web panel\nAfter=network-online.target\nWants=network-online.target\n" +
		"[Service]\n" + unitEnvLines() + "Environment=\"WAT_PANEL_DATA=" + panelDataDir() + "\"\n" +
		"ExecStart=" + P.Bin + " -panel " + panelConf() + "\nRestart=always\nRestartSec=2\n" +
		"[Install]\nWantedBy=multi-user.target\n"
	if err := atomicWrite(filepath.Join(ud, panelUnit()+".service"), []byte(svc), 0o644); err != nil {
		Err("Could not write the panel unit: " + err.Error())
		return false
	}
	if Systemctl("daemon-reload") != nil || Systemctl("enable", "--now", panelUnit()+".service") != nil {
		Err("The panel did not start. Look at: journalctl -u " + panelUnit())
		return false
	}
	fwOpen(strconv.Itoa(cfg.Port) + "/tcp")
	Ok("Web panel is on.")
	if os.Getenv("WAT_INSTALL_HANDOFF") == "1" {
		twofa := "off · turn it on in the panel (Settings) or with `" + P.Self + " panel 2fa`"
		if cfg.TOTP != "" {
			twofa = "on"
		}
		saveFirstOpen(func(f *firstOpenInfo) {
			f.Installed = true
			f.PanelURL = panelURL(cfg)
			f.PanelUser = cfg.User
			if pass != "" {
				f.PanelPass = pass
			}
			f.Panel2FA = twofa
		})
	}
	panelPrint(cfg, pass)
	return true
}

// firstOpenInfo carries the one-time post-install status + web panel login from install.sh into the first open
// of MainMenu (4.5.6). Stored 0600 in $CONF/.first-open and deleted immediately when MainMenu reads it.
type firstOpenInfo struct {
	Installed  bool   `json:"installed,omitempty"`
	PairedHost string `json:"paired_host,omitempty"`
	PanelURL   string `json:"panel_url,omitempty"`
	PanelUser  string `json:"panel_user,omitempty"`
	PanelPass  string `json:"panel_pass,omitempty"`
	Panel2FA   string `json:"panel_2fa,omitempty"`
}

func firstOpenPath() string { return filepath.Join(P.Conf, ".first-open") }

func saveFirstOpen(fn func(*firstOpenInfo)) {
	var f firstOpenInfo
	if b, err := os.ReadFile(firstOpenPath()); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	fn(&f)
	_ = os.MkdirAll(P.Conf, 0o755)
	if b, err := json.Marshal(&f); err == nil {
		_ = atomicWrite(firstOpenPath(), append(b, '\n'), 0o600)
	}
}

func consumeFirstOpen() *firstOpenInfo {
	p := firstOpenPath()
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	_ = os.Remove(p) // delete immediately so a one-time plaintext password never stays on disk
	var f firstOpenInfo
	if json.Unmarshal(b, &f) != nil {
		return nil
	}
	if !f.Installed && f.PairedHost == "" && f.PanelURL == "" {
		return nil
	}
	return &f
}

func renderFirstOpenFooter(w io.Writer, f *firstOpenInfo) {
	if f == nil {
		return
	}
	fmt.Fprintln(w)
	if f.PairedHost != "" {
		fmt.Fprintf(w, "  %s✓%s %sInstallation & pairing successful%s %s(%s)%s\n", GRN, RST, BOLD, RST, GRY, f.PairedHost, RST)
	} else {
		fmt.Fprintf(w, "  %s✓%s %sInstallation successful.%s\n", GRN, RST, BOLD, RST)
	}
	if f.PanelURL != "" {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "  %sAddress%s   %s%s%s\n", GRY, RST, BOLD, f.PanelURL, RST)
		fmt.Fprintf(w, "  %sUsername%s  %s\n", GRY, RST, f.PanelUser)
		if f.PanelPass != "" {
			fmt.Fprintf(w, "  %sPassword%s  %s%s%s   %s(shown once; `%s panel reset` makes a new one)%s\n", GRY, RST, BOLD+YEL, f.PanelPass, RST, GRY, P.Self, RST)
		}
		if f.Panel2FA != "" {
			fmt.Fprintf(w, "  %s2FA%s       %s\n", GRY, RST, f.Panel2FA)
		}
	}
}

func panelDisable(forget bool) bool {
	cfg, _ := panel.LoadConfig(panelConf())
	_ = Systemctl("disable", "--now", panelUnit()+".service")
	_ = os.Remove(filepath.Join(unitDir(), panelUnit()+".service"))
	_ = Systemctl("daemon-reload")
	if cfg != nil {
		fwClose(strconv.Itoa(cfg.Port) + "/tcp")
	}
	if forget {
		if cfg != nil {
			_ = os.Remove(cfg.CertFile)
			_ = os.Remove(cfg.KeyFile)
		}
		_ = os.Remove(panelConf())
		_ = os.RemoveAll(panelDataDir())
		Ok("Web panel is off; its address, password and records are deleted.")
	} else {
		Ok("Web panel is off. `" + P.Self + " panel on` brings it back at the same address.")
	}
	return true
}

// panelIPs: this server's addresses for the certificate (public first).
func panelIPs() []net.IP {
	var out []net.IP
	if ip := net.ParseIP(publicIP()); ip != nil {
		out = append(out, ip)
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() && !n.IP.Equal(firstIP(out)) {
			out = append(out, n.IP)
		}
	}
	return out
}

func firstIP(l []net.IP) net.IP {
	if len(l) == 0 {
		return nil
	}
	return l[0]
}

func panelURL(cfg *panel.Config) string {
	host := orStr(publicIP(), "SERVER-IP")
	if cfg.ACMEName != "" && net.ParseIP(cfg.ACMEName) == nil {
		host = cfg.ACMEName
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("https://%s:%d/%s/", host, cfg.Port, cfg.Path)
}

// panelPrint shows how to reach the panel. pass is printed only when it was just made (it is stored hashed).
func panelPrint(cfg *panel.Config, pass string) {
	u := panelURL(cfg)
	fmt.Fprintln(Stdout)
	fmt.Fprintf(Stdout, "  %sAddress%s   %s%s%s\n", GRY, RST, BOLD, u, RST)
	fmt.Fprintf(Stdout, "  %sUsername%s  %s\n", GRY, RST, cfg.User)
	if pass != "" {
		fmt.Fprintf(Stdout, "  %sPassword%s  %s%s%s   %s(shown once; `%s panel reset` makes a new one)%s\n", GRY, RST, BOLD+YEL, pass, RST, GRY, P.Self, RST)
	} else { // stored hashed, so it cannot be shown again
		fmt.Fprintf(Stdout, "  %sPassword%s  %sthe one shown when the panel was first turned on; forgot it? `%s panel reset`%s\n", GRY, RST, GRY, P.Self, RST)
	}
	twofa := "off · turn it on in the panel (Settings) or with `" + P.Self + " panel 2fa`"
	if cfg.TOTP != "" {
		twofa = "on"
	}
	fmt.Fprintf(Stdout, "  %s2FA%s       %s\n", GRY, RST, twofa)
	if fp := panel.CertFingerprint(cfg.CertFile); fp != "" && cfg.CertKind != "acme" {
		fmt.Fprintf(Stdout, "  %sCertificate SHA-256%s\n  %s\n", GRY, RST, fp)
		Hint("The browser warns once (the certificate is made on this server). Check its SHA-256 matches the one above.")
	}
	if q, err := panel.EncodeQR(u); err == nil && IsTTY {
		fmt.Fprintln(Stdout)
		fmt.Fprint(Stdout, q.Terminal())
	}
	fmt.Fprintln(Stdout)
}

func panelShow(withQR bool) bool {
	cfg, err := panel.LoadConfig(panelConf())
	if err != nil {
		Hint("The web panel is off. Turn it on with: " + P.Self + " panel on")
		return false
	}
	if panelOn() {
		Ok("Web panel is running.")
	} else {
		Warn("Web panel is set up but not running. Start it with: " + P.Self + " panel on")
	}
	if out, err := exec.Command("timedatectl", "show", "-p", "NTPSynchronized", "--value").Output(); err == nil &&
		strings.TrimSpace(string(out)) != "yes" {
		Warn("This server's clock is not synced; 2FA codes may be refused.")
	}
	if !withQR {
		return true
	}
	panelPrint(cfg, "")
	return true
}

func panelRestartIfOn() {
	if panelOn() {
		_ = Systemctl("restart", panelUnit()+".service")
	}
}

func panelReset() bool {
	cfg, err := panel.LoadConfig(panelConf())
	if err != nil {
		Err("The web panel is not set up (" + P.Self + " panel on).")
		return false
	}
	pass := panel.RandToken(15)
	h, err := panel.HashPassword(pass)
	if err == nil {
		cfg.PassHash = h
		err = cfg.Save()
	}
	if err != nil {
		Err(err.Error())
		return false
	}
	panelRestartIfOn() // also signs every browser out
	Ok("New password set; every browser was signed out.")
	panelPrint(cfg, pass)
	return true
}

func panel2FAReset() bool {
	cfg, err := panel.LoadConfig(panelConf())
	if err != nil {
		Err("The web panel is not set up (" + P.Self + " panel on).")
		return false
	}
	cfg.TOTP, cfg.TOTPLast, cfg.Recovery = "", 0, nil
	if err := cfg.Save(); err != nil {
		Err(err.Error())
		return false
	}
	panelRestartIfOn()
	Ok("2FA is off. Turn it on again in the panel or with `" + P.Self + " panel 2fa`.")
	return true
}

// panel2FAEnroll sets up 2FA from the console: QR + key, then one code to confirm.
func panel2FAEnroll() bool {
	cfg, err := panel.LoadConfig(panelConf())
	if err != nil {
		Err("The web panel is not set up (" + P.Self + " panel on).")
		return false
	}
	sec := panel.NewTOTPSecret()
	uri := panel.TOTPURI(cfg.Title, cfg.User, sec)
	fmt.Fprintln(Stdout)
	Hint("Scan this with an authenticator app (Google Authenticator, Aegis, 2FAS, Bitwarden…):")
	if q, err := panel.EncodeQR(uri); err == nil {
		fmt.Fprint(Stdout, q.Terminal())
	}
	fmt.Fprintf(Stdout, "  %sOr type this key%s  %s\n\n", GRY, RST, sec)
	var code string
	if IsTTY {
		code = Ask("6-digit code from the app", "")
	} else {
		fmt.Fprint(Stdout, "  6-digit code: ")
		code, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	step, ok := panel.VerifyTOTP(sec, code, time.Now(), 0)
	if !ok {
		Err("That code does not match. Check the phone's and the server's time, then run this again.")
		return false
	}
	plain, hashed := panel.NewRecoveryCodes()
	cfg.TOTP, cfg.TOTPLast, cfg.Recovery = sec, step, hashed
	if err := cfg.Save(); err != nil {
		Err(err.Error())
		return false
	}
	panelRestartIfOn()
	Ok("2FA is on.")
	Hint("Recovery codes, each works once. Keep them somewhere safe; they are not shown again:")
	for _, c := range plain {
		fmt.Fprintf(Stdout, "    %s\n", c)
	}
	return true
}

// panelMenu is Settings → Web panel.
func panelMenu() {
	sel := 0
	for {
		_, cerr := panel.LoadConfig(panelConf())
		items := []Item{}
		if panelOn() {
			items = append(items,
				Item{Key: "u", Label: "Show address", Desc: "address, username, certificate, QR code"},
				Item{Key: "2", Label: "Two-factor", Desc: "set up 2FA with a QR code"},
				Item{Key: "r", Label: "New password", Desc: "signs every browser out"},
				Item{Key: "x", Label: "Turn 2FA off", Desc: "if the phone is lost"},
				Item{Key: "o", Label: RED + "Turn off" + RST, Desc: "stops it and closes its port; the address is kept"})
		} else {
			d := "manage tunnels and the exit server from a browser"
			if cerr == nil {
				d = "set up before; comes back at the same address"
			}
			items = append(items, Item{Key: "n", Label: "Turn on", Desc: d})
		}
		head := func(w io.Writer) { Title(w, "Web panel", onOff(panelOn())) }
		i, k := Choose(head, items, &sel, []string{"⏎", "run", "esc", "back"}, 0)
		if k == "esc" || k == "q" || k == "eof" || k == "0" {
			return
		}
		if i < 0 {
			continue
		}
		ClearScreen()
		switch items[i].Key {
		case "n":
			panelEnable("")
		case "u":
			panelShow(true)
		case "2":
			panel2FAEnroll()
		case "r":
			panelReset()
		case "x":
			panel2FAReset()
		case "o":
			panelDisable(false)
		}
		Pause()
		ClearScreen()
	}
}

// PanelUnit is the panel's systemd unit name (the panel restarts itself after a certificate change).
func PanelUnit() string { return panelUnit() }

// panelDomainOK: a host name whose address is this server's public IP (when that is known), so Let's Encrypt can
// check it. It prints why not.
func panelDomainOK(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	if net.ParseIP(d) != nil || !strings.Contains(d, ".") || strings.Trim(d, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		Err("Give a domain name like panel.example.com (an IP needs no domain: answer no above).")
		return false
	}
	ip := publicIP()
	if ip == "" {
		return true
	}
	addrs, err := panelLookup(d)
	if err != nil {
		Err(d + " does not resolve yet (" + err.Error() + "). Add an A record for it pointing at " + ip + ".")
		return false
	}
	for _, a := range addrs {
		if a == ip {
			return true
		}
	}
	Err(d + " points at " + strings.Join(addrs, ", ") + ", not this server (" + ip + "). Fix its A record (behind Cloudflare: DNS only, grey cloud).")
	return false
}

var panelLookup = net.LookupHost

// panelFirstCert asks Let's Encrypt for DOMAIN, or this server's public IP when it is empty. When that fails the
// self-signed certificate stays and the panel asks again by itself every 6 hours (acme-auto); a domain is kept
// in acme-name so the retry and the printed address use it.
func panelFirstCert(cfg *panel.Config, domain string) {
	name := domain
	if name == "" {
		name = publicIP()
		if ip := net.ParseIP(name); ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return // no public IP known: the self-signed certificate it is, the panel retries later
		}
	}
	Hint("Getting a Let's Encrypt certificate for " + name + " (needs port 80 or 443 reachable for a few seconds) ...")
	if err := panel.IssueACME(cfg, name, func(f string, a ...any) { Hint(fmt.Sprintf(f, a...)) }); err != nil {
		Warn("No certificate yet: " + err.Error())
		Hint("The panel starts with its own certificate and asks Let's Encrypt again by itself every 6 hours.")
		if domain != "" {
			cfg.ACMEName = domain
			_ = cfg.Save()
		}
		return
	}
	Ok("Certificate for " + name + " is in place.")
}
