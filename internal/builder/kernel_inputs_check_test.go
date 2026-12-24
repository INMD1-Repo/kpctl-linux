// 이 파일: 커널 헤더(compile.h) 누락 감지와 kpctl-kernel-debug.sh 의 ready()·Launchpad dbgsym 폴백을 검증합니다.
package builder

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"kpctl/internal/model"
)

func TestAutoKernelChecksCompileHeader(t *testing.T) {
	const (
		kernel  = "6.8.0-999990-generic"
		version = "6.8.0-999990.999990"
		sig     = "Ubuntu " + version + "-generic 6.8.12"
	)

	setup := func(t *testing.T, withHeader, autoDebug, helperFail bool) (*Builder, string, string) {
		t.Helper()
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "ubuntu-noble", ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "vmlinux-"+kernel), []byte("debug"), 0o644); err != nil {
			t.Fatal(err)
		}
		headersRoot := filepath.Join(root, "headers")
		if withHeader {
			header := filepath.Join(headersRoot, "linux-headers-"+kernel, "include/generated/compile.h")
			if err := os.MkdirAll(filepath.Dir(header), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(header, []byte(`#define LINUX_COMPILER "gcc-13 (Ubuntu 13.3.0-6ubuntu2) 13.3.0"`+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		calls := filepath.Join(root, "calls")
		helper := filepath.Join(root, "debug-helper")
		helperBody := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$KPCTL_CHECK_CALLS\"\n"
		if helperFail {
			helperBody += "echo 'helper failed' >&2\nexit 3\n"
		}
		if err := os.WriteFile(helper, []byte(helperBody), 0o755); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(root, "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KPCTL_CHECK_CALLS", calls)
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		b := &Builder{
			headersRoot: headersRoot,
			cfg: &Config{
				Series:           "noble",
				GitRoot:          root,
				DebugDir:         root,
				AutoDebugSymbols: &autoDebug,
				DebugHelper:      helper,
			},
		}
		return b, calls, headersRoot
	}

	t.Run("missing compile.h triggers installDebug", func(t *testing.T) {
		b, calls, _ := setup(t, false, true, false)
		if _, err := b.autoKernel(model.HostKernel{Kernel: kernel, Signature: sig}); err != nil {
			t.Fatalf("autoKernel failed: %v", err)
		}
		data, err := os.ReadFile(calls)
		if err != nil {
			t.Fatalf("expected installDebug call, got error: %v", err)
		}
		if want := kernel + " " + version; strings.TrimSpace(string(data)) != want {
			t.Fatalf("installer args = %q, want %q", strings.TrimSpace(string(data)), want)
		}
	})

	t.Run("missing compile.h error names header when installDebug fails", func(t *testing.T) {
		b, _, headersRoot := setup(t, false, true, true)
		_, err := b.autoKernel(model.HostKernel{Kernel: kernel, Signature: sig})
		wantHeader := filepath.Join(headersRoot, "linux-headers-"+kernel, "include/generated/compile.h")
		if err == nil || !strings.Contains(err.Error(), "커널 헤더 없음") || !strings.Contains(err.Error(), wantHeader) {
			t.Fatalf("expected header-specific error containing %q, got: %v", wantHeader, err)
		}
	})

	t.Run("both vmlinux and compile.h present skips installDebug", func(t *testing.T) {
		b, calls, _ := setup(t, true, true, false)
		if _, err := b.autoKernel(model.HostKernel{Kernel: kernel, Signature: sig}); err != nil {
			t.Fatalf("autoKernel failed: %v", err)
		}
		if _, err := os.Stat(calls); !os.IsNotExist(err) {
			t.Fatalf("expected no installDebug call, stat err = %v", err)
		}
	})

	t.Run("missing compile.h skips installDebug when AutoDebugSymbols is false", func(t *testing.T) {
		b, calls, _ := setup(t, false, false, false)
		if _, err := b.autoKernel(model.HostKernel{Kernel: kernel, Signature: sig}); err != nil {
			t.Fatalf("autoKernel failed: %v", err)
		}
		if _, err := os.Stat(calls); !os.IsNotExist(err) {
			t.Fatalf("expected no installDebug call when AutoDebugSymbols=false, stat err = %v", err)
		}
	})
}

func TestKernelDebugReadyAndLaunchpadFallback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kpctl-kernel-debug.sh requires root (id -u = 0)")
	}
	script, err := filepath.Abs("../../deploy/kpctl-kernel-debug.sh")
	if err != nil {
		t.Fatal(err)
	}
	const (
		kernel  = "6.8.0-999991-generic"
		abi     = "6.8.0-999991"
		version = "6.8.0-999991.999991"
		oldVer  = "6.8.0-999991.999990"
	)
	vmlinux := filepath.Join("/usr/lib/debug/boot", "vmlinux-"+kernel)
	if _, err := os.Stat(vmlinux); err == nil {
		t.Skipf("unexpected existing file %s", vmlinux)
	}
	var createdDirs []string
	for _, dir := range []string{"/usr/lib/debug", "/usr/lib/debug/boot"} {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			createdDirs = append(createdDirs, dir)
		}
	}
	if err := os.WriteFile(vmlinux, []byte("debug"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove(vmlinux)
		for i := len(createdDirs) - 1; i >= 0; i-- {
			_ = os.Remove(createdDirs[i])
		}
	})

	runHelper := func(t *testing.T, state string, curlFailPattern string, args ...string) (string, int, string, string) {
		t.Helper()
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		stateFile := filepath.Join(dir, "state")
		if err := os.WriteFile(stateFile, []byte(state), 0o644); err != nil {
			t.Fatal(err)
		}
		aptLog := filepath.Join(dir, "apt.log")
		curlLog := filepath.Join(dir, "curl.log")
		dpkgLog := filepath.Join(dir, "dpkg.log")

		writeStub := func(name, body string) {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// stateFile lines: "<package> <status> <version>"
		writeStub("dpkg-query", fmt.Sprintf(`
fmt=""
pkg=""
while [ $# -gt 0 ]; do
  case "$1" in
    -W) shift ;;
    -f=*) fmt="${1#-f=}"; shift ;;
    *) pkg="$1"; shift ;;
  esac
done
line=$(awk -v p="$pkg" '$1==p {print; exit}' %q)
[ -n "$line" ] || exit 1
status=$(echo "$line" | awk '{print $2}')
ver=$(echo "$line" | awk '{print $3}')
case "$fmt" in
  '${db:Status-Status}') printf '%%s' "$status" ;;
  '${Version}') printf '%%s' "$ver" ;;
  *) exit 1 ;;
esac
`, stateFile))
		writeStub("apt-get", fmt.Sprintf(`printf '%%s\n' "$*" >> %q; exit 1`, aptLog))
		writeStub("curl", fmt.Sprintf(`
url=""
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
printf '%%s\n' "$url" >> %q
for pat in %s; do
  case "$url" in *"$pat"*) exit 22 ;; esac
done
[ -n "$out" ] && : > "$out"
exit 0
`, curlLog, curlFailPattern))
		writeStub("dpkg", fmt.Sprintf(`
if [ "${1:-}" = "--print-architecture" ]; then echo amd64; exit 0; fi
printf '%%s\n' "$*" >> %q
if [ "${1:-}" = "-i" ]; then
  shift
  for f in "$@"; do
    base=$(basename "$f")
    pkg="${base%%%%_*}"
    ver=$(echo "$base" | cut -d_ -f2)
    printf '%%s installed %%s\n' "$pkg" "$ver" >> %q
  done
fi
exit 0
`, dpkgLog, stateFile))

		cmd := exec.Command("bash", append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		aptData, _ := os.ReadFile(aptLog)
		curlData, _ := os.ReadFile(curlLog)
		dpkgData, _ := os.ReadFile(dpkgLog)
		_ = dpkgData
		return string(out), code, string(aptData), string(curlData)
	}

	baseWithoutABI := fmt.Sprintf("linux-headers-%s installed %s\nlinux-modules-%s installed %s\nlinux-image-%s installed %s\n",
		kernel, version, kernel, version, kernel, version)
	baseWithABI := baseWithoutABI + fmt.Sprintf("linux-headers-%s installed %s\n", abi, version)
	fullSigned := baseWithABI + fmt.Sprintf("linux-image-%s-dbgsym installed %s\n", kernel, version)
	abiMismatch := baseWithoutABI + fmt.Sprintf("linux-headers-%s installed %s\nlinux-image-%s-dbgsym installed %s\n", abi, oldVer, kernel, version)

	t.Run("non-controller ready rejects missing linux-headers-ABI", func(t *testing.T) {
		out, _, aptLog, _ := runHelper(t, baseWithoutABI, "dbgsym", kernel)
		if strings.Contains(out, "이미 있음") || !strings.Contains(aptLog, "install") {
			t.Fatalf("expected ready() to reject missing linux-headers-%s; out=%q apt=%q", abi, out, aptLog)
		}
	})

	t.Run("non-controller ready accepts installed set without version", func(t *testing.T) {
		out, code, aptLog, _ := runHelper(t, baseWithABI, "", kernel)
		if code != 0 || !strings.Contains(out, "이미 있음") || aptLog != "" {
			t.Fatalf("expected ready() without V to pass; code=%d out=%q apt=%q", code, out, aptLog)
		}
	})

	t.Run("non-controller ready rejects version mismatch on linux-headers-ABI", func(t *testing.T) {
		out, _, aptLog, _ := runHelper(t, abiMismatch, "dbgsym", kernel, version)
		if strings.Contains(out, "이미 있음") || !strings.Contains(aptLog, "install") {
			t.Fatalf("expected ready() to reject version mismatch on %s; out=%q apt=%q", abi, out, aptLog)
		}
	})

	t.Run("non-controller ready rejects missing dbgsym at requested version", func(t *testing.T) {
		out, _, aptLog, _ := runHelper(t, baseWithABI, "dbgsym", kernel, version)
		if strings.Contains(out, "이미 있음") || !strings.Contains(aptLog, "install") {
			t.Fatalf("expected ready() to reject missing dbgsym at %s; out=%q apt=%q", version, out, aptLog)
		}
	})

	t.Run("non-controller ready accepts exact version match across all packages", func(t *testing.T) {
		out, code, aptLog, _ := runHelper(t, fullSigned, "", kernel, version)
		if code != 0 || !strings.Contains(out, "이미 있음") || aptLog != "" {
			t.Fatalf("expected ready() with matching V to pass; code=%d out=%q apt=%q", code, out, aptLog)
		}
	})

	t.Run("launchpad falls back from unsigned dbgsym to signed dbgsym", func(t *testing.T) {
		unsignedName := fmt.Sprintf("linux-image-unsigned-%s-dbgsym_%s_amd64.ddeb", kernel, version)
		signedName := fmt.Sprintf("linux-image-%s-dbgsym_%s_amd64.ddeb", kernel, version)
		out, code, _, curlLog := runHelper(t, "", unsignedName, kernel, version)
		if code != 0 || !strings.Contains(out, "설치 완료") {
			t.Fatalf("expected fallback install to succeed; code=%d out=%q curl=%q", code, out, curlLog)
		}
		ui := strings.Index(curlLog, unsignedName)
		si := strings.Index(curlLog, signedName)
		if ui < 0 || si < 0 || ui > si {
			t.Fatalf("expected unsigned dbgsym tried before signed dbgsym; curl=%q", curlLog)
		}
	})

	t.Run("launchpad fails with exit 3 when both dbgsym downloads fail", func(t *testing.T) {
		unsignedName := fmt.Sprintf("linux-image-unsigned-%s-dbgsym_%s_amd64.ddeb", kernel, version)
		signedName := fmt.Sprintf("linux-image-%s-dbgsym_%s_amd64.ddeb", kernel, version)
		out, code, _, curlLog := runHelper(t, "", unsignedName+" "+signedName, kernel, version)
		if code != 3 {
			t.Fatalf("expected exit 3 when both dbgsym fail; code=%d out=%q curl=%q", code, out, curlLog)
		}
	})
}
