// 이 파일: 시험 모드와 산출물에 맞는 VM을 선택하고 실행 단계와 정리 결과를 기록합니다.
package testvm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"kpctl/internal/model"
)

var signingKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ArtifactSet은 실제 배포 사본, 서명 전 원본과 같은 키의 이전 누적본입니다.
// KeyID는 모드별 로그 이름에도 넣어 여러 서명 키의 시험 증거를 덮어쓰지 않습니다.
type ArtifactSet struct {
	ModulePath   string
	UnsignedPath string
	PreviousPath string
	KeyID        string
}

type testRun struct {
	mode, key string
	steps     []model.VMTestStep
}

func (r *testRun) step(name, status, detail string) {
	for i := range r.steps {
		if r.steps[i].Name == name {
			r.steps[i].Status, r.steps[i].Detail = status, detail
			return
		}
	}
	r.steps = append(r.steps, model.VMTestStep{Mode: r.mode, KeyID: r.key, Name: name, Status: status, Detail: detail})
}

// scriptSteps는 게스트 스크립트의 단계별 출력을 시험 결과로 변환하고 실패한 단계를 보존합니다.
func (r *testRun) scriptSteps(out string, runErr error) error {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.SplitN(line, "\t", 4)
		if len(fields) == 4 && fields[0] == "KPCTL_STEP" {
			r.step(fields[1], fields[2], fields[3])
		}
	}
	var incomplete []string
	for i := range r.steps {
		if r.steps[i].Status == "running" {
			r.steps[i].Status = "failed"
			r.steps[i].Detail = "시험 단계의 완료 증거가 없습니다"
			if runErr != nil {
				r.steps[i].Detail = runErr.Error()
			}
		}
		if r.steps[i].Status == "failed" {
			incomplete = append(incomplete, r.steps[i].Name)
		}
	}
	if len(incomplete) > 0 {
		return fmt.Errorf("VM module test has failed or incomplete stages: %s", strings.Join(incomplete, ", "))
	}
	return nil
}

// Run은 기존 호출자를 유지하는 단일 산출물 진입점입니다.
func (m *Manager) Run(ctx context.Context, jobID int, kernel, mode, modulePath string) error {
	_, err := m.RunWithArtifacts(ctx, jobID, kernel, mode, ArtifactSet{ModulePath: modulePath})
	return err
}

// RunWithArtifacts는 모드·키별 증거와 정리까지 끝난 결과를 반환합니다.
func (m *Manager) RunWithArtifacts(ctx context.Context, jobID int, kernel, mode string, artifacts ArtifactSet) ([]model.VMTestStep, error) {
	run := &testRun{mode: mode, key: artifacts.KeyID}
	if jobID < 1 || !validMode(mode) || (artifacts.KeyID != "" && !signingKeyPattern.MatchString(artifacts.KeyID)) {
		return nil, fmt.Errorf("invalid test VM job, firmware mode, or signing key")
	}
	name := fmt.Sprintf("kpctl-test-%d-%s", jobID, mode)
	if artifacts.KeyID != "" {
		name += "-" + artifacts.KeyID
	}
	var err error
	if fixed, ok := m.cfg.Fixed[kernel][mode]; ok {
		err = m.runFixed(ctx, kernel, name, artifacts, fixed, run)
	} else {
		err = m.runDisposable(ctx, jobID, kernel, name, artifacts, run)
	}
	return run.steps, err
}

// runDisposable는 생성 전에 시험 VM을 등록하고 시험 결과와 무관하게 별도 문맥에서 정리합니다.
func (m *Manager) runDisposable(ctx context.Context, jobID int, kernel, name string, artifacts ArtifactSet, run *testRun) (resultErr error) {
	image, ok := m.cfg.Images[kernel][run.mode]
	if !ok {
		return fmt.Errorf("test_vm has no fixed VM or image for %s/%s", kernel, run.mode)
	}
	select {
	case m.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-m.slots }()
	vm := Instance{ID: name, Name: name, JobID: jobID, Firmware: run.mode}
	if err := m.registry.Remember(vm); err != nil {
		return err
	}
	var externalTimeout bool
	defer func() {
		resultErr = errors.Join(resultErr, m.cleanupDisposable(vm.ID, name, externalTimeout, run))
	}()
	out, err := m.command(ctx, m.cfg.CreateCmd, Variables{Name: name, Disk: image.Disk, Vars: image.Vars, Firmware: run.mode, Memory: m.cfg.Memory, CPUs: m.cfg.CPUs})
	if err != nil {
		externalTimeout = errors.Is(err, context.DeadlineExceeded)
		return fmt.Errorf("create_cmd: %w", err)
	}
	e, err := parseEndpoint(out)
	if err != nil {
		if safeID(e.ID) && e.ID != vm.ID {
			err = errors.Join(err, m.Delete(context.Background(), e.ID))
		}
		return err
	}
	vm.ID = e.ID
	if err := m.registry.Remember(vm); err != nil {
		return err
	}
	if e.ID != name {
		if err := m.registry.Forget(name); err != nil {
			return err
		}
	}
	return m.runGuest(ctx, e, kernel, name, artifacts, run, false)
}

func (m *Manager) cleanupDisposable(vmID, name string, externalTimeout bool, run *testRun) error {
	var cleanupErr error
	// 요청이 취소돼도 콘솔 증거와 VM 삭제는 독립된 수명으로 끝냅니다.
	cleanupCtx := context.Background()
	console, err := m.command(cleanupCtx, m.cfg.ConsoleLogCmd, Variables{ID: vmID})
	if err != nil {
		cleanupErr = fmt.Errorf("console_log_cmd: %w", err)
		console += "\nconsole_log_cmd: " + err.Error() + "\n"
		if errors.Is(err, context.DeadlineExceeded) {
			externalTimeout = true
		}
	}
	if logErr := os.WriteFile(filepath.Join(m.logDir, name+".console.log"), []byte(console), 0o640); logErr != nil {
		cleanupErr = errors.Join(cleanupErr, logErr)
	}
	if hasPanic(console) {
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("kernel panic/oops in VM console (see testlogs/%s.console.log)", name))
		run.step("kernel_log", "failed", "kernel panic/oops in VM console")
	}
	deleteErr := m.Delete(cleanupCtx, vmID)
	if externalTimeout {
		deleteErr = errors.Join(deleteErr, m.Delete(cleanupCtx, vmID))
	}
	if deleteErr != nil {
		run.step("cleanup", "failed", deleteErr.Error())
	}
	return errors.Join(cleanupErr, deleteErr)
}

func fixedEndpoint(vm FixedVM) Endpoint {
	e := Endpoint{Host: vm.Host, Port: vm.Port, ID: "fixed"}
	if e.Port == 0 {
		e.Port = 22
	}
	return e
}

func (e Endpoint) address() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

func hasPanic(log string) bool {
	return strings.Contains(log, "Kernel panic") || strings.Contains(log, "Oops:")
}

func (m *Manager) runFixed(ctx context.Context, kernel, name string, artifacts ArtifactSet, vm FixedVM, run *testRun) error {
	e := fixedEndpoint(vm)
	for _, wait := range []chan struct{}{m.slots, m.fixedBusy[e.address()]} {
		select {
		case wait <- struct{}{}:
			defer func() { <-wait }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return m.runGuest(ctx, e, kernel, name, artifacts, run, true)
}
