package daemonctl

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
)

// EnabledFilePath returns the path to the persistent list of tunnels enabled in daemon mode.
func EnabledFilePath(confDir string) string {
	return filepath.Join(confDir, ".daemon-enabled")
}

// ValidTunnelName verifies that name is safe as a tunnel identifier and filename component.
func ValidTunnelName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "-") || strings.Contains(name, "..") {
		return false
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.'
		if !ok {
			return false
		}
	}
	return true
}

// LoadEnabled reads <confDir>/.daemon-enabled and returns a sorted, deduplicated list of valid tunnel names.
// A missing file returns (nil, nil).
func LoadEnabled(confDir string) ([]string, error) {
	b, err := os.ReadFile(EnabledFilePath(confDir))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !ValidTunnelName(line) {
			return nil, fmt.Errorf("invalid tunnel name %q in %s", line, EnabledFilePath(confDir))
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	sort.Strings(out)
	return out, nil
}

// SaveEnabled atomically writes the sorted, deduplicated list of enabled tunnels to <confDir>/.daemon-enabled.
func SaveEnabled(confDir string, names []string) error {
	unlock, err := sysutil.WriteLock("")
	if err != nil {
		return err
	}
	defer unlock()
	return saveEnabledUnlocked(confDir, names)
}

func saveEnabledUnlocked(confDir string, names []string) error {
	seen := map[string]bool{}
	var clean []string
	for _, raw := range names {
		n := strings.TrimSpace(raw)
		if n == "" {
			continue
		}
		if !ValidTunnelName(n) {
			return fmt.Errorf("invalid tunnel name %q", n)
		}
		if !seen[n] {
			seen[n] = true
			clean = append(clean, n)
		}
	}
	sort.Strings(clean)
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return err
	}
	var b strings.Builder
	for _, n := range clean {
		b.WriteString(n)
		b.WriteByte('\n')
	}
	target := EnabledFilePath(confDir)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

// SetEnabled adds or removes name in <confDir>/.daemon-enabled atomically under the shared write lock.
func SetEnabled(confDir, name string, on bool) error {
	if !ValidTunnelName(name) {
		return fmt.Errorf("invalid tunnel name %q", name)
	}
	unlock, err := sysutil.WriteLock("")
	if err != nil {
		return err
	}
	defer unlock()

	cur, err := LoadEnabled(confDir)
	if err != nil {
		return err
	}
	var next []string
	found := false
	for _, n := range cur {
		if n == name {
			found = true
			if !on {
				continue
			}
		}
		next = append(next, n)
	}
	if on && !found {
		next = append(next, name)
	}
	return saveEnabledUnlocked(confDir, next)
}
