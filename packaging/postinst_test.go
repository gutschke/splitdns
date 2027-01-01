// Package packaging tests the Debian maintainer scripts.
package packaging

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// postinsts returns the server postinst of both packaging paths: the debhelper one and
// the one embedded in build-deb.sh. They are separate copies, so both are tested.
func postinsts(t *testing.T) map[string]string {
	t.Helper()
	deb, err := os.ReadFile("../debian/splitdnsd.postinst")
	if os.IsNotExist(err) {
		t.Skip("no debian/ here (source tarball)")
	}
	if err != nil {
		t.Fatal(err)
	}
	build, err := os.ReadFile("../scripts/build-deb.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(build), "cat > \"$S/DEBIAN/postinst\" <<'EOF'\n")
	if !ok {
		t.Fatal("build-deb.sh: server postinst not found")
	}
	embedded, _, ok := strings.Cut(rest, "\nEOF\n")
	if !ok {
		t.Fatal("build-deb.sh: end of server postinst not found")
	}
	return map[string]string{"debian": string(deb), "build-deb": embedded}
}

// runPostinst runs script as an upgrade, with its absolute paths moved under root and
// PATH reduced to stubs. Modes are applied for real; ownership changes need root, so
// they are only logged. It returns the log.
func runPostinst(t *testing.T, script, root string) string {
	t.Helper()
	tmp := t.TempDir()
	log := filepath.Join(tmp, "log")
	bin := filepath.Join(tmp, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"getent", "addgroup", "adduser", "systemctl", "deb-systemd-helper", "deb-systemd-invoke"} {
		stub(n, "exit 0")
	}
	record := `echo "${0##*/} $*" >> '` + log + "'\n"
	stub("chgrp", record)
	// install -d -m MODE -o USER -g GROUP DIR, minus the ownership.
	stub("install", record+`[ "$1 $2 $4 $6" = "-d -m -o -g" ] && [ $# = 8 ] || exit 9
/usr/bin/install -d -m "$3" "$8"`)
	for _, n := range []string{"find", "chmod"} {
		p, err := exec.LookPath(n)
		if err != nil {
			t.Skipf("%s not available", n)
		}
		if err := os.Symlink(p, filepath.Join(bin, n)); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"/etc/splitdns", "/var/lib/splitdns"} {
		script = strings.ReplaceAll(script, p, root+p)
	}
	file := filepath.Join(tmp, "postinst")
	if err := os.WriteFile(file, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", file, "configure", "0.0.1")
	cmd.Env = []string{"PATH=" + bin}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("postinst: %v\n%s", err, out)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Error(err)
		return
	}
	if got := fi.Mode().Perm(); got != want {
		t.Errorf("%s: mode %04o, want %04o", filepath.Base(path), got, want)
	}
}

func put(t *testing.T, path string, mode os.FileMode, dir bool) {
	t.Helper()
	var err error
	if dir {
		err = os.MkdirAll(path, 0o700)
	} else {
		err = os.WriteFile(path, []byte("x\n"), 0o600)
	}
	if err == nil {
		err = os.Chmod(path, mode) // not subject to the umask
	}
	if err != nil {
		t.Fatal(err)
	}
}

// A certificate deploy user that is not in the splitdns group must be able to pass
// through /etc/splitdns to its own tls/ directory, but not list it or read the secrets.
func TestPostinstFreshInstall(t *testing.T) {
	for name, script := range postinsts(t) {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			runPostinst(t, script, root)
			wantMode(t, root+"/etc/splitdns", 0o751)
			wantMode(t, root+"/etc/splitdns/secrets", 0o750)
			wantMode(t, root+"/var/lib/splitdns", 0o700)
		})
	}
}

// Packages up to 0.5.2 closed /etc/splitdns to others, which also hid anything in it
// that was world-readable. Opening it must not expose those entries.
func TestPostinstUpgradeExposesNothing(t *testing.T) {
	for name, script := range postinsts(t) {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			etc := root + "/etc/splitdns"
			put(t, etc, 0o750, true)
			put(t, etc+"/splitdnsd.toml", 0o644, false)
			put(t, etc+"/kept.toml", 0o640, false)
			put(t, etc+"/tls", 0o755, true)
			put(t, etc+"/tls/adn.key", 0o644, false)

			log := runPostinst(t, script, root)
			wantMode(t, etc, 0o751)
			wantMode(t, etc+"/splitdnsd.toml", 0o640)
			wantMode(t, etc+"/kept.toml", 0o640)
			wantMode(t, etc+"/tls", 0o750)
			// The service read these as "other", so it needs the group now.
			for _, f := range []string{"/splitdnsd.toml", "/tls"} {
				if !strings.Contains(log, "chgrp splitdns "+etc+f+"\n") {
					t.Errorf("%s was closed without giving it to group splitdns; log:\n%s", f, log)
				}
			}
			if strings.Contains(log, "kept.toml") {
				t.Errorf("kept.toml was already closed but got touched; log:\n%s", log)
			}

			// Once the directory is open, modes are the administrator's choice.
			put(t, etc+"/notify.toml", 0o644, false)
			runPostinst(t, script, root)
			wantMode(t, etc, 0o751)
			wantMode(t, etc+"/notify.toml", 0o644)
		})
	}
}
