package installer

// install.sh run for real by sh (and dash when there is one), without root:
// curl, uname, id and sudo are stubs (writeStubs) that log what they were
// asked, and the system paths of the script are under a temporary
// RELNET_TEST_ROOT. sudo only logs: nothing privileged ever runs.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"relnet/internal/buildinfo"
	"relnet/internal/releasesig"
)

// shells are the sh implementations to run install.sh with.
func shells(t *testing.T) []string {
	out := []string{"sh"}
	if p, err := exec.LookPath("dash"); err == nil {
		out = append(out, p)
	}
	return out
}

type harness struct {
	t      *testing.T
	dir    string // stubs, web root, logs
	web    string // what the stub curl serves: <web>/<path of the URL>
	script string
	env    []string
	root   string // RELNET_TEST_ROOT
}

func newHarness(t *testing.T, script string) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{t: t, dir: dir, web: filepath.Join(dir, "web")}
	if err := os.MkdirAll(h.web, 0o755); err != nil {
		t.Fatal(err)
	}
	h.script = filepath.Join(dir, "install.sh")
	if err := os.WriteFile(h.script, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	writeStubs(t, filepath.Join(dir, "bin"))
	root := filepath.Join(dir, "root")
	for _, d := range []string{"run/systemd/system", "usr/local/libexec/relnet"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.root = root
	h.env = []string{
		"RELNET_TEST_ROOT=" + root,
		"PATH=" + filepath.Join(dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + dir,
		"STUB_LOG=" + filepath.Join(dir, "log"),
		"STUB_WEB=" + h.web,
		"RELNET_BASE_URL=https://get.test",
		"FAKE_OS=Linux",
		"FAKE_ARCH=x86_64",
	}
	return h
}

func (h *harness) put(path string, data []byte) {
	h.t.Helper()
	p := filepath.Join(h.web, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// run runs install.sh with shell sh; stdin "" = /dev/null.
func (h *harness) run(sh, stdin string, env []string, args ...string) (out string, code int) {
	h.t.Helper()
	_ = os.Remove(filepath.Join(h.dir, "log"))
	cmd := exec.Command(sh, append([]string{h.script}, args...)...)
	cmd.Env = append(append([]string{}, h.env...), env...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // no /dev/tty
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return b.String(), ee.ExitCode()
	} else if err != nil {
		h.t.Fatal(err)
	}
	return b.String(), 0
}

// log is what the stubs were asked (one command per line).
func (h *harness) log() string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "log"))
	return string(b)
}

func writeStubs(t *testing.T, bin string) {
	t.Helper()
	stubs := map[string]string{
		// curl [flags] URL [-o FILE]: <STUB_WEB>/<URL without scheme and host>.
		"curl": `#!/bin/sh
echo "curl $*" >>"$STUB_LOG"
out='' url=''
while [ $# -gt 0 ]; do
	case $1 in
	-o) out=$2; shift ;;
	http*) url=$1 ;;
	esac
	shift
done
f="$STUB_WEB/${url#*://*/}"
[ -f "$f" ] || exit 22
if [ -n "$out" ]; then cat "$f" >"$out"; else cat "$f"; fi
`,
		"uname": `#!/bin/sh
case $1 in -m) echo "$FAKE_ARCH" ;; *) echo "$FAKE_OS" ;; esac
`,
		// Not root, so the script uses sudo; and no user relnet.
		"id": `#!/bin/sh
case $1 in -u) echo 1000 ;; *) exit 1 ;; esac
`,
		// sudo logs and runs nothing. relnet service install logs the
		// contents of its -authkey-file.
		"sudo": `#!/bin/sh
echo "sudo $*" >>"$STUB_LOG"
case " $* " in
*" service install "*)
	while [ $# -gt 0 ]; do
		[ "$1" != -authkey-file ] || echo "authkey-file: $(cat "$2")" >>"$STUB_LOG"
		shift
	done
	exit "${STUB_SERVICE_INSTALL_RC:-0}"
	;;
*" status "*) echo "node n1 (laptop) 100.64.0.1" ;;
*" tee "*) cat >/dev/null ;;
" cat "*) exec "$@" ;;
*" systemctl show "*) echo 0 ;;
esac
exit 0
`,
	}
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// haveOpenSSL3 is install.sh's find_openssl.
func haveOpenSSL3() bool {
	for _, o := range []string{"openssl", "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"} {
		out, err := exec.Command(o, "version").Output()
		if err == nil && strings.HasPrefix(string(out), "OpenSSL ") && len(out) > 8 && out[8] >= '3' && out[8] <= '9' {
			return true
		}
	}
	return false
}

// release is a release as scripts/build-release.sh lays it out, signed.
type release struct {
	version  string
	binary   []byte
	manifest []byte
	sig      []byte
	sums     []byte
}

func newRelease(t *testing.T, priv ed25519.PrivateKey, version string) release {
	t.Helper()
	r := release{version: version, binary: []byte("#!/bin/sh\necho relnet " + version + "\n")}
	name := "relnet_" + version + "_linux_amd64"
	sum := sha256.Sum256(r.binary)
	hexsum := hex.EncodeToString(sum[:])
	// Other platforms first: the script must pick its own.
	r.manifest = fmt.Appendf(nil, `{
  "format": "relnet-manifest-v1",
  "version": "%s",
  "created_at": "2026-12-21T00:00:00Z",
  "files": [
    {"goos": "darwin", "goarch": "arm64", "name": "relnet_%s_darwin_arm64", "size": 10, "sha256": "%s"},
    {"goos": "linux", "goarch": "amd64", "name": "%s", "size": %d, "sha256": "%s"}
  ]
}
`, version, version, strings.Repeat("ab", 32), name, len(r.binary), hexsum)
	var err error
	if r.sig, err = releasesig.Sign(priv, r.manifest); err != nil {
		t.Fatal(err)
	}
	r.sums = fmt.Appendf(nil, "%s  %s\n", hexsum, name)
	return r
}

func (h *harness) publish(r release) {
	dir := "relnet/" + r.version + "/"
	h.put(dir+"relnet_"+r.version+"_linux_amd64", r.binary)
	h.put(dir+"SHA256SUMS", r.sums)
	if r.manifest != nil {
		h.put(dir+"manifest.json", r.manifest)
	}
	if r.sig != nil {
		h.put(dir+"manifest.json.sig", r.sig)
	}
	h.put("relnet/latest", []byte(r.version+"\n"))
}

func newKey(t *testing.T) (string, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), priv
}

// 1.6 (C-04): the installer checks the release signature, so a mirror that
// serves another binary (with a SHA256SUMS that matches it) is refused.
func TestScriptVerifiesReleaseSignature(t *testing.T) {
	if !haveOpenSSL3() {
		t.Skip("no OpenSSL 3: install.sh cannot check signatures here")
	}
	pub, priv := newKey(t)
	otherPub, otherPriv := newKey(t)
	const v = "v1.2.3"
	good := newRelease(t, priv, v)

	evil := good
	evil.binary = []byte("#!/bin/sh\necho owned\n")
	s := sha256.Sum256(evil.binary)
	evil.sums = fmt.Appendf(nil, "%s  relnet_%s_linux_amd64\n", hex.EncodeToString(s[:]), v)

	otherKey := good
	otherKey.sig, _ = releasesig.Sign(otherPriv, good.manifest)

	// A real signature of another release, relabelled.
	old := newRelease(t, priv, "v1.2.2")
	relabelled := good
	relabelled.manifest = old.manifest
	relabelled.sig = []byte(strings.Replace(string(old.sig), "version v1.2.2", "version "+v, 1))

	unsigned := good
	unsigned.sig = nil

	cases := []struct {
		name  string
		r     release
		keys  []string
		args  []string
		ok    bool
		match string
	}{
		{"signed", good, []string{pub}, nil, true, "release signature verified"},
		{"second key", good, []string{otherPub, pub}, nil, true, "release signature verified"},
		{"binary swapped on the mirror", evil, []string{pub}, nil, false, "does not match the signed manifest"},
		{"untrusted key", otherKey, []string{pub}, nil, false, "does not verify"},
		{"another release", relabelled, []string{pub}, nil, false, "does not verify"},
		{"unsigned", unsigned, []string{pub}, nil, false, "no signed manifest"},
		{"unsigned, skipped", unsigned, []string{pub}, []string{"--insecure-skip-signature"}, true, "NOT checked"},
		{"no keys", evil, nil, nil, true, "NOT verified as a release"},
	}
	for _, sh := range shells(t) {
		for _, c := range cases {
			t.Run(filepath.Base(sh)+"/"+c.name, func(t *testing.T) {
				h := newHarness(t, withKeys(script, c.keys))
				h.publish(c.r)
				dest := filepath.Join(h.dir, "relnet")
				out, code := h.run(sh, "", nil, append([]string{"--download", dest}, c.args...)...)
				if (code == 0) != c.ok || !strings.Contains(out, c.match) {
					t.Fatalf("exit %d, want ok=%v and %q:\n%s", code, c.ok, c.match, out)
				}
				got, err := os.ReadFile(dest)
				if c.ok && (err != nil || !bytes.Equal(got, c.r.binary)) {
					t.Fatalf("downloaded %q, %v", got, err)
				}
				if !c.ok && err == nil {
					t.Fatal("a refused binary was written")
				}
				if c.keys == nil && strings.Contains(out, "signature verified") {
					t.Fatal("presented as verified without a key")
				}
			})
		}
	}
}

func TestWithKeys(t *testing.T) {
	pub, _ := newKey(t)
	s := withKeys(script, []string{"", "not base64", base64.StdEncoding.EncodeToString([]byte("short")), pub})
	if !strings.Contains(s, "\nRELEASE_KEYS='"+pub+"'\n") {
		t.Fatalf("RELEASE_KEYS not filled with the one valid key")
	}
	if s := withKeys(script, []string{"", ""}); !strings.Contains(s, "\nRELEASE_KEYS=''\n") {
		t.Fatal("no keys must leave RELEASE_KEYS empty")
	}
}

// The installer this build serves checks signatures with its release key.
func TestScriptHasTheReleaseKey(t *testing.T) {
	k := buildinfo.ReleaseKeys[0]
	if b, err := base64.StdEncoding.Strict().DecodeString(k); err != nil || len(b) != ed25519.PublicKeySize {
		t.Fatalf("the current release key %q is not a base64 ed25519 public key", k)
	}
	if !strings.Contains(Script(), "\nRELEASE_KEYS='"+k) {
		t.Fatal("install.sh does not carry the current release key")
	}
}

var releaseKeysRE = regexp.MustCompile(`(?m)^RELEASE_KEYS='.*'$`)

// withoutKeys is s with no release keys, for the tests that are not about
// signatures: nobody can sign their releases with the real key.
func withoutKeys(s string) string { return releaseKeysRE.ReplaceAllString(s, "RELEASE_KEYS=''") }

// agentHarness serves release v1.2.3 without keys, as a control would serve
// the script: with a default control.
func agentHarness(t *testing.T) *harness {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("as root the script would not go through the sudo stub")
	}
	_, priv := newKey(t)
	h := newHarness(t, withoutKeys(For("https://relnet.example.com", "v1.2.3")))
	h.publish(newRelease(t, priv, "v1.2.3"))
	return h
}

// 1.7 (C-05): the auth key never goes in a command line; it is read from a
// file, stdin or the terminal and handed to relnet service install in a file.
func TestScriptAuthKey(t *testing.T) {
	const key = "rla_0123456789abcdefABCDEF"
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		stdin string
		env   []string
		args  []string
		ok    bool
		match string
	}{
		{"file", "", nil, []string{"--auth-key-file", keyFile}, true, "joined as"},
		{"file from the environment", "", []string{"RELNET_AUTH_KEY_FILE=" + keyFile}, nil, true, "joined as"},
		{"stdin", key + "\n", nil, []string{"--auth-key-file", "-"}, true, "joined as"},
		{"old variable, with a warning", "", []string{"RELNET_AUTH_KEY=" + key}, nil, true, "every user of this machine can read the key"},
		{"ask without a terminal", "", nil, []string{"--ask-key"}, false, "--ask-key needs a terminal"},
		{"empty file", "", nil, []string{"--auth-key-file", "/dev/null"}, false, "is empty"},
		{"missing file", "", nil, []string{"--auth-key-file", keyFile + ".nope"}, false, "cannot read it"},
		{"not a key", "rla_x; reboot\n", nil, []string{"--auth-key-file", "-"}, false, "does not look like an auth key"},
	}
	for _, sh := range shells(t) {
		for _, c := range cases {
			t.Run(filepath.Base(sh)+"/"+c.name, func(t *testing.T) {
				h := agentHarness(t)
				out, code := h.run(sh, c.stdin, c.env, append([]string{"--name", "laptop"}, c.args...)...)
				if (code == 0) != c.ok || !strings.Contains(out, c.match) {
					t.Fatalf("exit %d, want ok=%v and %q:\n%s\nlog:\n%s", code, c.ok, c.match, out, h.log())
				}
				if !c.ok {
					return
				}
				log := h.log()
				if !strings.Contains(log, "authkey-file: "+key+"\n") {
					t.Errorf("relnet service install did not get the key in its file:\n%s", log)
				}
				for _, l := range strings.Split(log, "\n") {
					if strings.HasPrefix(l, "sudo ") && strings.Contains(l, key) {
						t.Errorf("the key is in a command line: %s", l)
					}
				}
			})
		}
	}
}

// 1.7 (C-05): the panel's command does not put the key in sudo's arguments
// (dashboard/src/api.ts installCommand).
func TestPanelCommandKeepsTheKeyOutOfArgv(t *testing.T) {
	b, err := os.ReadFile("../../dashboard/src/api.ts")
	if err != nil {
		t.Skip(err)
	}
	src := string(b)
	i := strings.Index(src, "export function installCommand")
	if i < 0 {
		t.Fatal("installCommand not found in dashboard/src/api.ts")
	}
	fn := src[i:]
	if j := strings.Index(fn, "\n}\n"); j > 0 {
		fn = fn[:j]
	}
	if strings.Contains(fn, "RELNET_AUTH_KEY") || !strings.Contains(fn, "--ask-key") {
		t.Fatalf("installCommand must ask for the key (--ask-key), not pass it in sudo's environment:\n%s", fn)
	}
}

// 1.8 (C-09): root runs relnet from /usr/local/libexec/relnet, only root's;
// /usr/local/bin/relnet is a link for the CLI and root never runs it.
func TestScriptInstallsWhereOnlyRootWrites(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("rla_k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sh := range shells(t) {
		t.Run(filepath.Base(sh), func(t *testing.T) {
			h := agentHarness(t)
			bin := h.root + "/usr/local/libexec/relnet/relnet"
			out, code := h.run(sh, "", nil, "--auth-key-file", keyFile)
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			log := h.log()
			for _, want := range []string{
				"sudo install -m 0755 ", " " + bin + "\n",
				"sudo ln -sf " + bin + " " + h.root + "/usr/local/bin/relnet\n",
				"sudo " + bin + " service install -authkey-file ",
			} {
				if !strings.Contains(log, want) {
					t.Errorf("log lacks %q:\n%s", want, log)
				}
			}
			for _, l := range strings.Split(log, "\n") {
				if strings.HasPrefix(l, "sudo "+h.root+"/usr/local/bin/relnet") {
					t.Errorf("root ran the CLI link: %s", l)
				}
			}
		})
		for name, break_ := range map[string]func(h *harness){
			"writable directory": func(h *harness) { _ = os.Chmod(h.root+"/usr/local/libexec/relnet", 0o777) },
			"writable above":     func(h *harness) { _ = os.Chmod(h.root+"/usr/local", 0o775) },
		} {
			t.Run(filepath.Base(sh)+"/"+name, func(t *testing.T) {
				h := agentHarness(t)
				break_(h)
				out, code := h.run(sh, "", nil, "--auth-key-file", keyFile)
				if code == 0 || !strings.Contains(out, "is not only root's") {
					t.Fatalf("exit %d:\n%s", code, out)
				}
				if strings.Contains(h.log(), "sudo install -m 0755") {
					t.Fatal("installed anyway")
				}
			})
		}
	}
}

// 1.8: run again, the agent's service is installed again with its saved
// arguments (so an old unit moves to the new binary), without the spent key.
func TestScriptAgentRerunReinstallsTheService(t *testing.T) {
	h := agentHarness(t)
	for f, data := range map[string]string{
		"/etc/systemd/system/relnet.service": "[Unit]\n",
		"/etc/relnet/up.args":                "-control\nhttps://relnet.example.com\n-name\nlaptop\n-authkey-file\n/etc/relnet/authkey\n",
	} {
		if err := os.MkdirAll(filepath.Dir(h.root+f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.root+f, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, code := h.run("sh", "", nil)
	want := "sudo " + h.root + "/usr/local/libexec/relnet/relnet service install -- -control https://relnet.example.com -name laptop\n"
	if code != 0 || !strings.Contains(h.log(), want) {
		t.Fatalf("exit %d, want %q:\n%s\nlog:\n%s", code, want, out, h.log())
	}
}

// 3.3 (C-08): the agent defaults to the userspace backend (NAT traversal),
// and what follows -- goes to relnet up.
func TestScriptUpArgs(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("rla_k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"default", nil, "-- -control https://relnet.example.com -name laptop -backend userspace\n"},
		{"passed through", []string{"--", "-backend", "kernel", "-advertise-routes", "10.0.0.0/24"},
			"-- -control https://relnet.example.com -name laptop -backend kernel -advertise-routes 10.0.0.0/24\n"},
		{"other flags", []string{"--", "-accept-routes"}, "-- -control https://relnet.example.com -name laptop -backend userspace -accept-routes\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := agentHarness(t)
			out, code := h.run("sh", "", nil, append([]string{"--auth-key-file", keyFile, "--name", "laptop"}, c.args...)...)
			if code != 0 || !strings.Contains(h.log(), " service install -authkey-file ") || !strings.Contains(h.log(), c.want) {
				t.Fatalf("exit %d, want %q:\n%s\nlog:\n%s", code, c.want, out, h.log())
			}
		})
	}
	h := newHarness(t, Script())
	out, code := h.run("sh", "", nil, "--domain", "relnet.example.com", "--yes", "--", "-backend", "kernel")
	if code == 0 || !strings.Contains(out, "only for adding a machine") {
		t.Fatalf("control with relnet up arguments: exit %d\n%s", code, out)
	}
}

// C-13/U16: --help prints the options also when the script comes from a
// pipe (curl … | sh -s -- --help), where there is no file to read them from.
func TestScriptHelpFromAPipe(t *testing.T) {
	for _, sh := range shells(t) {
		cmd := exec.Command(sh, "-s", "--", "--help")
		cmd.Stdin = strings.NewReader(For("https://relnet.example.com", ""))
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--auth-key-file FILE") || !strings.Contains(string(out), "--uninstall") {
			t.Fatalf("%s: %v\n%s", sh, err, out)
		}
	}
}

// C-15: --purge asks before deleting the data; without a terminal it needs
// --yes.
func TestScriptPurgeNeedsConfirmation(t *testing.T) {
	h := newHarness(t, Script())
	out, code := h.run("sh", "", nil, "--uninstall", "--purge")
	if code == 0 || !strings.Contains(out, "add --yes to confirm") || strings.Contains(h.log(), "rm -rf") {
		t.Fatalf("purged without confirmation: exit %d\n%s\nlog:\n%s", code, out, h.log())
	}
	out, code = h.run("sh", "", nil, "--uninstall", "--purge", "--yes")
	if code != 0 || !strings.Contains(h.log(), "sudo rm -rf "+h.root+"/var/lib/relnet-control ") {
		t.Fatalf("--yes did not purge: exit %d\n%s\nlog:\n%s", code, out, h.log())
	}
	out, code = h.run("sh", "", nil, "--uninstall")
	if code != 0 || strings.Contains(h.log(), "rm -rf") {
		t.Fatalf("plain uninstall: exit %d\n%s\nlog:\n%s", code, out, h.log())
	}
}

// C-18: --control is https://, or http:// only to this very machine: the
// exact host, not a prefix of it, and no user@ in front of the host.
func TestScriptControlURL(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("rla_k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for url, ok := range map[string]bool{
		"https://relnet.example.com":         true,
		"https://relnet.example.com:8443/":   true,
		"https://10.0.0.1":                   true,
		"http://localhost:7070":              true,
		"http://127.0.0.1":                   true,
		"http://[::1]:7070":                  true,
		"http://localhost.evil.example":      false,
		"http://127.0.0.1.evil.example":      false,
		"http://localhost@evil.example":      false,
		"https://relnet.example.com@evil.co": false,
		"http://relnet.example.com":          false,
		"ftp://relnet.example.com":           false,
		"https://relnet.example.com:x":       false,
		"https://":                           false,
		"https://-x.example.com":             false,
	} {
		t.Run(url, func(t *testing.T) {
			h := agentHarness(t)
			out, code := h.run("sh", "", nil, "--auth-key-file", keyFile, "--control", url)
			joined := strings.Contains(h.log(), "service install")
			if (code == 0) != ok || joined != ok {
				t.Fatalf("exit %d (joined %v), want ok=%v:\n%s", code, joined, ok, out)
			}
		})
	}
}

// C-23: when relnet service install fails, the key it may have copied to
// /etc/relnet/authkey does not stay there.
func TestScriptKeyRemovedWhenServiceInstallFails(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("rla_k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := agentHarness(t)
	out, code := h.run("sh", "", []string{"STUB_SERVICE_INSTALL_RC=1"}, "--auth-key-file", keyFile)
	if code == 0 || !strings.Contains(h.log(), "sudo rm -f "+h.root+"/etc/relnet/authkey\n") {
		t.Fatalf("exit %d:\n%s\nlog:\n%s", code, out, h.log())
	}
}

// C-26: downloads are https only (also after a redirect), with retries and a
// time limit, and the version (which goes in URLs) is vX.Y.Z.
func TestScriptDownloads(t *testing.T) {
	_, priv := newKey(t)
	h := newHarness(t, withoutKeys(Script()))
	h.publish(newRelease(t, priv, "v1.2.3"))
	dest := filepath.Join(h.dir, "relnet")
	out, code := h.run("sh", "", nil, "--download", dest)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, l := range strings.Split(strings.TrimSpace(h.log()), "\n") {
		if !strings.HasPrefix(l, "curl -fsSL --proto =https --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 600 ") {
			t.Errorf("curl without the safe flags: %s", l)
		}
	}
	for _, v := range []string{"v1.2.3/../../x", "latest", "v1.2", "1.2.3"} {
		out, code := h.run("sh", "", nil, "--download", dest, "--version", v)
		if code == 0 || !strings.Contains(out, "is not vX.Y.Z") {
			t.Errorf("--version %s: exit %d\n%s", v, code, out)
		}
	}
	h.put("relnet/latest", []byte("v1.2.3/../../evil\n"))
	if out, code := h.run("sh", "", nil, "--download", dest); code == 0 || !strings.Contains(out, "is not vX.Y.Z") {
		t.Errorf("a bad relnet/latest: exit %d\n%s", code, out)
	}
}

// C-11: run again with other --tls/--domain/--email, the installer says that
// it does not change them, and changes nothing (it used to update and say
// nothing).
func TestScriptRerunWithOtherOptions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the script would not go through the sudo stub")
	}
	_, priv := newKey(t)
	setup := func(t *testing.T, env string) *harness {
		h := newHarness(t, withoutKeys(Script()))
		h.publish(newRelease(t, priv, "v1.2.3"))
		for f, data := range map[string]string{
			"/etc/systemd/system/relnet-control.service": "[Unit]\n",
			"/etc/relnet/control.env":                    env,
		} {
			if err := os.MkdirAll(filepath.Dir(h.root+f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(h.root+f, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return h
	}
	const acme = "# relnet control flags\nRELNET_ARGS=\"-db /var/lib/relnet-control/relnet.db -secret-key-file /var/lib/relnet-control/relnet.key -acme-domain relnet.example.com -acme-cache /var/lib/relnet-control/acme -acme-email me@example.com\"\nRELNET_PUBLIC_URL=\"https://relnet.example.com\"\n"
	const own = "RELNET_ARGS=\"-db x -listen :443 -public-url https://relnet.example.com -tls-cert /etc/relnet/tls.crt -tls-key /etc/relnet/tls.key\"\nRELNET_PUBLIC_URL=\"https://relnet.example.com\"\n"
	const none = "RELNET_ARGS=\"-db x -listen :7070 -public-url http://203.0.113.10:7070\"\nRELNET_PUBLIC_URL=\"http://203.0.113.10:7070\"\n"
	for _, c := range []struct {
		name, env string
		args      []string
		ok        bool
	}{
		{"none, plain update", none, nil, true},
		{"none, same options", none, []string{"--tls", "none", "--domain", "203.0.113.10", "--port", "7070"}, true},
		{"none, other port", none, []string{"--port", "8080"}, false},
		{"none, other address", none, []string{"--domain", "203.0.113.11"}, false},
		{"none to acme", none, []string{"--tls", "acme", "--domain", "relnet.example.com"}, false},
		{"plain update", acme, nil, true},
		{"same options", acme, []string{"--tls", "acme", "--domain", "https://RELNET.example.com/", "--email", "me@example.com"}, true},
		{"other tls", acme, []string{"--tls", "proxy"}, false},
		{"other domain", acme, []string{"--domain", "other.example.com"}, false},
		{"other email", acme, []string{"--email", "you@example.com"}, false},
		{"own, new certificate", own, []string{"--cert", "/etc/hosts", "--key", "/etc/hosts"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := setup(t, c.env)
			out, code := h.run("sh", "", nil, c.args...)
			updated := strings.Contains(h.log(), "sudo systemctl restart relnet-control")
			if (code == 0) != c.ok || updated != c.ok {
				t.Fatalf("exit %d (updated %v), want ok=%v:\n%s\nlog:\n%s", code, updated, c.ok, out, h.log())
			}
			if !c.ok && (!strings.Contains(out, "nothing was changed") || strings.Contains(h.log(), "sudo install -m 0755")) {
				t.Fatalf("changed something:\n%s\nlog:\n%s", out, h.log())
			}
			if c.env == own && !strings.Contains(h.log(), "sudo install -m 0640 -g relnet /etc/hosts "+h.root+"/etc/relnet/tls.crt") {
				t.Fatalf("certificate not copied:\n%s", h.log())
			}
		})
	}
}

// A control server without a domain: http://IP:PORT, only when asked for.
func TestScriptWithoutDomain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the script would not go through the sudo stub")
	}
	_, priv := newKey(t)
	for _, c := range []struct {
		name string
		args []string
		url  string // "" = refused
		msg  string
	}{
		{"default port", []string{"--tls", "none", "--domain", "203.0.113.10"}, "http://203.0.113.10:7070", "Open in the firewall: 7070/tcp, 3478/udp"},
		{"port", []string{"--tls", "none", "--domain", "203.0.113.10", "--port", "8080"}, "http://203.0.113.10:8080", "Open in the firewall: 8080/tcp, 3478/udp"},
		{"private address", []string{"--tls", "none", "--domain", "192.168.1.5"}, "http://192.168.1.5:7070", "is a private address"},
		{"port in the address", []string{"--tls", "none", "--domain", "203.0.113.10:8080"}, "", "without the port"},
		{"a name", []string{"--tls", "none", "--domain", "relnet.example.com"}, "", "IPv4 address"},
		{"not an address", []string{"--tls", "none", "--domain", "203.0.113.256"}, "", "IPv4 address"},
		{"bad port", []string{"--tls", "none", "--domain", "203.0.113.10", "--port", "70000"}, "", "is not a port"},
		{"port with HTTPS", []string{"--domain", "relnet.example.com", "--port", "8080"}, "", "--port goes with --tls none"},
		{"HTTPS for an address", []string{"--domain", "203.0.113.10"}, "", "--tls none --domain 203.0.113.10"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, sh := range shells(t) {
				h := newHarness(t, withoutKeys(Script()))
				h.publish(newRelease(t, priv, "v1.2.3"))
				h.put("healthz", []byte("ok"))
				out, code := h.run(sh, "", nil, append(c.args, "--yes")...)
				if (code == 0) != (c.url != "") || !strings.Contains(out, c.msg) {
					t.Fatalf("%s: exit %d, want %q in:\n%s", sh, code, c.msg, out)
				}
				if c.url != "" && (!strings.Contains(h.log(), "-public-url "+c.url+"\n") || !strings.Contains(out, "travel unencrypted")) {
					t.Fatalf("%s: no %s, or no warning:\n%s\nlog:\n%s", sh, c.url, out, h.log())
				}
				if c.url == "" && strings.Contains(h.log(), "systemctl") {
					t.Fatalf("%s: refused, but it did something:\n%s", sh, h.log())
				}
			}
		})
	}
}

// An agent joins a control server without HTTPS only with --insecure-http,
// and then relnet up gets -insecure.
func TestScriptInsecureHTTP(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("rla_k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := agentHarness(t)
	args := []string{"--auth-key-file", keyFile, "--control", "http://203.0.113.10:7070"}
	if out, code := h.run("sh", "", nil, args...); code == 0 || !strings.Contains(out, "--insecure-http") {
		t.Fatalf("joined over http without --insecure-http: exit %d\n%s", code, out)
	}
	out, code := h.run("sh", "", nil, append(args, "--insecure-http")...)
	if code != 0 || !strings.Contains(h.log(), "-- -control http://203.0.113.10:7070 -backend userspace -insecure\n") || !strings.Contains(out, "unencrypted") {
		t.Fatalf("exit %d\n%s\nlog:\n%s", code, out, h.log())
	}
	if out, code := h.run("sh", "", nil, append(args[:3:3], "http://localhost@evil.example", "--insecure-http")...); code == 0 {
		t.Fatalf("accepted user@host:\n%s", out)
	}
}
