package app

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davis7dotsh/hermes-box/internal/config"
	"github.com/davis7dotsh/hermes-box/internal/process"
)

type hybridRunner struct {
	kex      string
	queryErr error
	runErr   error
	runs     []process.Spec
	queries  int
	bounded  bool
}

func (r *hybridRunner) Output(ctx context.Context, spec process.Spec) ([]byte, error) {
	if spec.Name != "ssh" || strings.Join(spec.Args, " ") != "-Q kex" {
		return nil, errors.New("unexpected capability probe")
	}
	r.queries++
	_, r.bounded = ctx.Deadline()
	return []byte(r.kex), r.queryErr
}

func (r *hybridRunner) Run(_ context.Context, spec process.Spec) error {
	r.runs = append(r.runs, spec)
	if r.runErr != nil && spec.Stderr != nil {
		_, _ = io.WriteString(spec.Stderr, "no matching key exchange method found")
	}
	return r.runErr
}

func TestSupportedHybridSSHKEX(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"curve25519-sha256\nsntrup761x25519-sha512@openssh.com\n", "sntrup761x25519-sha512@openssh.com"},
		{"sntrup761x25519-sha512@openssh.com\nmlkem768x25519-sha256\nsntrup761x25519-sha512\n", "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"},
		{"mlkem768x25519-sha256\n", "mlkem768x25519-sha256"},
	} {
		got, err := supportedHybridSSHKEX(tc.input)
		if err != nil || got != tc.want {
			t.Fatalf("supportedHybridSSHKEX(%q) = %q, %v; want %q", tc.input, got, err, tc.want)
		}
	}
	for _, input := range []string{"", "curve25519-sha256\necdh-sha2-nistp384\n", "mlkem768x25519-sha256-unknown"} {
		if _, err := supportedHybridSSHKEX(input); err == nil {
			t.Fatalf("accepted unsupported capabilities %q", input)
		}
	}
}

func TestHybridSSHFailureNeverSendsCommandOrToken(t *testing.T) {
	for _, runner := range []*hybridRunner{
		{kex: "curve25519-sha256\n"},
		{queryErr: errors.New("query failed")},
	} {
		application := New(t.TempDir(), config.Config{}, runner, io.Discard, io.Discard)
		if err := application.cmdStart(context.Background(), nil); err == nil {
			t.Fatal("start accepted unsupported SSH")
		}
		if err := application.cmdSSH(context.Background(), nil); err == nil {
			t.Fatal("interactive SSH accepted unsupported SSH")
		}
		if err := application.verifySSH(context.Background(), 2299); err == nil {
			t.Fatal("verification accepted unsupported SSH")
		}
		if err := application.runExecutorSSH(context.Background(), "remote command"); err == nil {
			t.Fatal("Executor command accepted unsupported SSH")
		}
		if err := application.runExecutorTokenSSH(context.Background(), "remote command", "synthetic-token"); err == nil {
			t.Fatal("Executor token accepted unsupported SSH")
		}
		if len(runner.runs) != 0 || !runner.bounded {
			t.Fatalf("failed preflight ran a command or lacked deadline: %#v", runner)
		}
	}
}

func TestHybridSSHHandshakeFailureIsReportedWithoutRetry(t *testing.T) {
	runner := &hybridRunner{kex: "mlkem768x25519-sha256\n", runErr: errors.New("exit status 255")}
	application := New(t.TempDir(), config.Config{}, runner, io.Discard, io.Discard)
	err := application.verifySSH(context.Background(), 2299)
	if err == nil || !strings.Contains(err.Error(), "no matching key exchange method") {
		t.Fatalf("missing handshake diagnostic: %v", err)
	}
	if len(runner.runs) != 1 || !containsArgument(runner.runs[0].Args, "KexAlgorithms=mlkem768x25519-sha256") {
		t.Fatalf("unexpected handshake or retry: %#v", runner.runs)
	}
}

func TestHybridSSHInteractiveCommandPreservesPolicy(t *testing.T) {
	runner := &startupRunner{}
	application := New(t.TempDir(), config.Config{MachineName: "test-box", SSHPort: 2299}, runner, io.Discard, io.Discard)
	if err := application.cmdSSH(context.Background(), []string{"printf", "remote command"}); err != nil {
		t.Fatal(err)
	}
	spec := runner.runs[len(runner.runs)-1]
	if spec.Name != "ssh" || containsArgument(spec.Args, "BatchMode=yes") ||
		!containsArgument(spec.Args, "KexAlgorithms=sntrup761x25519-sha512@openssh.com") ||
		strings.Join(spec.Args[len(spec.Args)-2:], " ") != "printf remote command" {
		t.Fatalf("interactive SSH changed policy or command: %#v", spec)
	}
}

// This runner writes only a synthetic fixture; it never invokes ssh-keygen.
type keyPolicyRunner struct{ generations int }

func (r *keyPolicyRunner) Run(_ context.Context, spec process.Spec) error {
	if spec.Name != "ssh-keygen" || !containsArgument(spec.Args, "rsa") || !containsArgument(spec.Args, "3072") {
		return errors.New("unexpected key generation policy")
	}
	r.generations++
	return os.WriteFile(spec.Args[len(spec.Args)-1], []byte("synthetic key fixture"), 0o600)
}

func (*keyPolicyRunner) Output(_ context.Context, spec process.Spec) ([]byte, error) {
	if spec.Name != "ssh-keygen" || !containsArgument(spec.Args, "-y") {
		return nil, errors.New("unexpected public-key operation")
	}
	return []byte("ssh-rsa synthetic-public-fixture\n"), nil
}

func TestEnsureKeyUsesInterimRSAOnlyForMissingDefault(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing bool
		external bool
	}{
		{name: "missing default"},
		{name: "existing default", existing: true},
		{name: "existing external", existing: true, external: true},
		{name: "missing external", external: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			cfg := config.Config{}
			if tc.external {
				cfg.SSHKey = filepath.Join(root, "external-fixture")
			}
			runner := &keyPolicyRunner{}
			application := New(root, cfg, runner, io.Discard, io.Discard)
			if err := application.prepareDirs(); err != nil {
				t.Fatal(err)
			}
			if tc.existing {
				if err := os.WriteFile(application.sshKey, []byte("unchanged synthetic fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := application.ensureKey(context.Background())
			if (err != nil) != (tc.external && !tc.existing) {
				t.Fatalf("ensureKey error = %v", err)
			}
			wantGenerations := 0
			if !tc.existing && !tc.external {
				wantGenerations = 1
			}
			if runner.generations != wantGenerations {
				t.Fatalf("generations = %d, want %d", runner.generations, wantGenerations)
			}
			if tc.existing {
				content, err := os.ReadFile(application.sshKey)
				if err != nil || string(content) != "unchanged synthetic fixture" {
					t.Fatal("existing key was replaced")
				}
			}
		})
	}
}

func transportScript(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "..", "guest", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestManagedTransportCurlPolicy(t *testing.T) {
	for _, name := range []string{"bootstrap.sh", "install-node.sh", "start.sh"} {
		t.Run(name, func(t *testing.T) {
			source := transportScript(t, name)
			for _, required := range []string{"--disable", "--tlsv1.3", "--curves X25519MLKEM768", "--proto-redir '=https'"} {
				if !strings.Contains(source, required) {
					t.Fatalf("missing %s", required)
				}
			}
			if strings.Contains(source, "--tlsv1.2") {
				t.Fatal("classical TLS floor retained")
			}
			if name != "start.sh" && strings.Count(source, `curl "${download_curl_args[@]}"`) != 2 {
				t.Fatal("both downloads must use the shared policy")
			}
			// Run only the backend preflight with a shell-function mock. No
			// provisioning, real transport, credentials or global files are used.
			start := strings.Index(source, "curl_backend=$(curl --disable --version)")
			end := strings.Index(source[start:], "fi\n") + start + len("fi\n")
			for _, backend := range []string{"OpenSSL/3.5.0", "OpenSSL/4.1.1", "OpenSSL/3.0.13", "GnuTLS/3.8.0", "LibreSSL/4.1.0"} {
				cmd := exec.Command("bash", "--noprofile", "--norc", "-c", "set -euo pipefail\ncurl() { printf 'curl 8.18.0 libcurl/8.18.0 %s\\n' \"$TEST_BACKEND\"; }\n"+source[start:end])
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TEST_BACKEND=" + backend}
				output, err := cmd.CombinedOutput()
				wantPass := backend == "OpenSSL/3.5.0" || backend == "OpenSSL/4.1.1"
				if (err == nil) != wantPass {
					t.Fatalf("backend %s: %v: %s", backend, err, output)
				}
			}
		})
	}
}

func TestManagedTransportGuestSSHPolicy(t *testing.T) {
	for _, name := range []string{"bootstrap.sh", "restore.sh"} {
		source := transportScript(t, name)
		start := strings.Index(source, "guest_kex_support=$(ssh -Q kex)")
		end := strings.Index(source[start:], "# OpenSSH uses the first value") + start
		for _, support := range []string{"mlkem768x25519-sha256\nsntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"} {
			cmd := exec.Command("bash", "--noprofile", "--norc", "-c", "set -euo pipefail\nssh() { printf '%s\\n' \"$TEST_KEX\"; }\n"+source[start:end]+"\nprintf '%s' \"$guest_kex\"")
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TEST_KEX=" + support}
			output, err := cmd.CombinedOutput()
			want, policyErr := supportedHybridSSHKEX(support)
			if (err == nil) != (policyErr == nil) || err == nil && string(output) != want {
				t.Fatalf("%s capabilities %q: %v, %s; want %q", name, support, err, output, want)
			}
		}
		for _, required := range []string{"00-hermes-box-kex.conf", `sshd -T | grep -Fx "kexalgorithms $guest_kex"`} {
			if !strings.Contains(source, required) {
				t.Fatalf("%s missing effective SSH policy validation: %s", name, required)
			}
		}
	}
}
