// 이 파일: 시험 VM의 접속 수단과 수명 관리 명령을 구성하고 남은 VM을 복구합니다.
package testvm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kpctl/internal/remote"
)

// Instance는 중단된 시험의 VM을 찾아 정리할 수 있도록 생성 의도와 작업 정보를 기록합니다.
type Instance struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	JobID    int    `json:"job_id"`
	Firmware string `json:"firmware"`
}

// Endpoint는 생성된 게스트의 관리 ID와 SSH 접속 위치를 담습니다.
type Endpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	ID   string `json:"id"`
}

// Registry는 생성 명령 전에 VM을 기록해 ID 응답이 유실되어도 복구할 수 있게 합니다. 이미 없는 ID도 안전하게 지울 수 있어야 합니다.
type Registry interface {
	Remember(Instance) error
	Forget(id string) error
}

// Runner는 시험 게스트에 명령을 보내거나 산출물을 복사하는 접속 수단입니다.
type Runner interface {
	Run(context.Context, Endpoint, string, string) (string, error)
	Copy(context.Context, Endpoint, string, string) error
}

// SSHRunner는 시험 VM 설정에 맞춘 SSH 연결로 Runner의 원격 작업을 수행합니다.
type SSHRunner struct{ Config Config }

func (s SSHRunner) ssh(e Endpoint) *remote.SSH {
	return &remote.SSH{User: s.Config.SSHUser, Port: e.Port, KeyFile: s.Config.SSHKey,
		Timeout: duration(s.Config.TestTimeout), Options: []string{
			"StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "LogLevel=ERROR"}}
}

// Run은 지정한 게스트에 명령과 표준 입력을 보내고 출력을 수집합니다.
func (s SSHRunner) Run(ctx context.Context, e Endpoint, command, stdin string) (string, error) {
	return s.ssh(e).RunContext(ctx, e.Host, command, stdin)
}

// Copy는 시험에 사용할 파일을 게스트의 지정 디렉터리에 전송합니다.
func (s SSHRunner) Copy(ctx context.Context, e Endpoint, path, dir string) error {
	return s.ssh(e).CopyContext(ctx, e.Host, []string{path}, dir)
}

// Manager는 설정된 동시 실행 한도 안에서 VM 시험과 정리·복구를 관리합니다.
type Manager struct {
	cfg      Config
	registry Registry
	runner   Runner
	slots    chan struct{}
	// One test at a time per fixed VM: a livepatch load is global guest state.
	fixedBusy map[string]chan struct{}
	logDir    string
	// PollInterval is configurable for deterministic tests; default is two seconds.
	PollInterval time.Duration
}

// New는 설정을 확인하고 시험 슬롯과 고정 VM별 잠금을 준비합니다.
func New(cfg Config, registry Registry, runner Runner, logDir string) (*Manager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if runner == nil {
		runner = SSHRunner{Config: cfg}
	}
	if registry == nil {
		return nil, fmt.Errorf("test_vm registry is required")
	}
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		return nil, err
	}
	busy := map[string]chan struct{}{}
	for _, vms := range cfg.Fixed {
		for _, vm := range vms {
			busy[fixedEndpoint(vm).address()] = make(chan struct{}, 1)
		}
	}
	return &Manager{cfg: cfg, registry: registry, runner: runner, fixedBusy: busy,
		slots: make(chan struct{}, cfg.MaxConcurrent), logDir: logDir, PollInterval: 2 * time.Second}, nil
}

func (m *Manager) environment() []string {
	return append(os.Environ(),
		"KPCTL_TESTVM_ALLOW_TCG="+strconv.FormatBool(m.cfg.AllowTCG),
		"KPCTL_TESTVM_LISTEN_ADDR="+m.cfg.ListenAddr,
		"KPCTL_TESTVM_PORT_RANGE="+m.cfg.PortRange,
		"KPCTL_TESTVM_MAX_CONCURRENT="+strconv.Itoa(m.cfg.MaxConcurrent),
		"KPCTL_TESTVM_SEED_ISO="+strconv.FormatBool(m.cfg.SeedISO),
		"KPCTL_TESTVM_SSH_PUBLIC_KEY="+m.cfg.SSHPublicKey,
		"KPCTL_TESTVM_SSH_USER="+m.cfg.SSHUser)
}

// command는 명령 템플릿에 VM 정보를 채우고 시간 제한 안에서 외부 관리 도구를 실행합니다.
func (m *Manager) command(parent context.Context, command []string, vars Variables) (string, error) {
	args, err := commandArgs(command, vars)
	if err != nil {
		return "", err
	}
	if len(args) == 0 {
		return "", fmt.Errorf("test_vm command is empty")
	}
	ctx, cancel := context.WithTimeout(parent, duration(m.cfg.CmdTimeout))
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = m.environment()
	// Killing the shell alone leaves local children running and holding stdout.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		return stdout.String(), fmt.Errorf("%s timed out or canceled: %w", args[0], ctx.Err())
	}
	if err != nil {
		return stdout.String(), fmt.Errorf("%s failed: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	if stderr.Len() > 0 {
		log.Printf("test_vm %s: %s", args[0], strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func safeID(id string) bool {
	return len(id) > 0 && len(id) <= 256 && !strings.ContainsAny(id, "\r\n\x00") && strings.TrimSpace(id) == id
}

func parseEndpoint(out string) (Endpoint, error) {
	var e Endpoint
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &e); err != nil {
		return e, fmt.Errorf("create_cmd last stdout line must be JSON {host,port,id}: %w", err)
	}
	if e.Port == 0 {
		e.Port = 22
	}
	if !validHost(e.Host) || !safeID(e.ID) || e.Port < 1 || e.Port > 65535 {
		return e, fmt.Errorf("create_cmd returned invalid host, port, or id")
	}
	return e, nil
}

// Delete는 삭제 제한 시간이 지나면 한 번 재시도하며 정리에 실패한 VM 기록은 보존합니다.
func (m *Manager) Delete(ctx context.Context, id string) error {
	if !safeID(id) {
		return fmt.Errorf("invalid test VM ID %q", id)
	}
	_, err := m.command(ctx, m.cfg.DeleteCmd, Variables{ID: id})
	if errors.Is(err, context.DeadlineExceeded) {
		_, err = m.command(ctx, m.cfg.DeleteCmd, Variables{ID: id})
	}
	if err != nil {
		return err
	}
	return m.registry.Forget(id)
}

// Recover는 새 작업을 받기 전에 저장된 ID와 외부 목록에서 발견한 VM을 합쳐 정리합니다.
func (m *Manager) Recover(ctx context.Context, recorded []Instance) error {
	// Fixed VMs are never created by the controller, so there is nothing to reap.
	if len(m.cfg.DeleteCmd) == 0 {
		return nil
	}
	ids := map[string]bool{}
	for _, vm := range recorded {
		if safeID(vm.ID) {
			ids[vm.ID] = true
		}
	}
	var out string
	var listErr error
	if len(m.cfg.ListCmd) > 0 {
		out, listErr = m.command(ctx, m.cfg.ListCmd, Variables{})
	}
	var errs []error
	if listErr != nil {
		errs = append(errs, fmt.Errorf("test_vm list_cmd: %w", listErr))
	}
	for _, id := range strings.Split(strings.TrimSpace(out), "\n") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if !safeID(id) {
			errs = append(errs, fmt.Errorf("list_cmd returned invalid ID %q", id))
			continue
		}
		ids[id] = true
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	for _, id := range ordered {
		if err := m.Delete(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("delete test VM %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}
