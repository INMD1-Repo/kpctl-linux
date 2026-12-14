// 이 파일: 게스트의 부팅 상태를 확인하고 패치 적용·롤백 시험과 정리를 수행합니다.
package testvm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/model"
)

var moduleNamePattern = regexp.MustCompile(`^kpctl_[A-Za-z0-9_]+$`)

// runGuest는 fixed와 disposable에 같은 검사와 독립 정리를 적용합니다.
func (m *Manager) runGuest(ctx context.Context, e Endpoint, kernel, name string, artifacts ArtifactSet, run *testRun, fixed bool) (resultErr error) {
	bootTimeout := duration(m.cfg.BootTimeout)
	if m.cfg.AllowTCG && !fixed {
		bootTimeout *= 4
	}
	if err := m.waitBoot(ctx, e, kernel, run.mode, bootTimeout); err != nil {
		run.step("boot", "failed", err.Error())
		return err
	}
	run.step("boot", "passed", "kernel/firmware/Secure Boot/lockdown/sig_enforce 확인")
	preCtx, cancel := context.WithTimeout(ctx, time.Minute)
	out, err := m.runner.Run(preCtx, e, "sudo -n sh -s", fixedPreScript)
	cancel()
	if err != nil {
		return fmt.Errorf("VM %s is not clean (reboot or repair it): %w: %s", e.address(), err, strings.TrimSpace(out))
	}
	bootID, baseline, _ := strings.Cut(out, "\n")
	bootID = strings.TrimSpace(bootID)
	if bootID == "" {
		return fmt.Errorf("VM boot ID and kernel log baseline are unavailable")
	}
	module := strings.TrimSuffix(filepath.Base(artifacts.ModulePath), ".ko")
	previous := ""
	if artifacts.PreviousPath != "" {
		previous = strings.TrimSuffix(filepath.Base(artifacts.PreviousPath), ".ko")
	}
	// 잘못된 이름은 cleanup의 경로나 외부 공급자를 건드리지 않도록 사전에 거부합니다.
	if !moduleNamePattern.MatchString(module) || (previous != "" && (!moduleNamePattern.MatchString(previous) || previous == module)) {
		return fmt.Errorf("invalid kpctl test module name %q or previous %q", module, previous)
	}
	cleanup := guestCleanup{
		name:     name,
		fixed:    fixed,
		module:   module,
		previous: previous,
		bootID:   bootID,
		baseline: baseline,
	}
	defer func() {
		cleanupErr := m.cleanupGuest(e, cleanup, run)
		resultErr = errors.Join(resultErr, cleanupErr)
	}()
	return m.testModule(ctx, e, name, artifacts, module, previous, run)
}

type guestCleanup struct {
	name     string
	fixed    bool
	module   string
	previous string
	bootID   string
	baseline string
}

func (m *Manager) cleanupGuest(e Endpoint, guest guestCleanup, run *testRun) error {
	// SSH 종료/시간 초과로 EXIT trap이 완료되지 못해도 알려진 두 모듈만 재정리합니다.
	postCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	command := "sudo -n sh -s -- " + shellQuote("/tmp/"+guest.name) + " " + shellQuote(guest.module) + " " + shellQuote(guest.previous)
	afterOut, cleanupErr := m.runner.Run(postCtx, e, command, fixedPostScript)
	logName := guest.name + ".kernel.log"
	if guest.fixed {
		logName = guest.name + ".console.log"
	}
	logErr := os.WriteFile(filepath.Join(m.logDir, logName), []byte(afterOut), 0o640)
	afterID, afterLog, _ := strings.Cut(afterOut, "\n")
	if cleanupErr != nil {
		run.step("cleanup", "failed", cleanupErr.Error())
		return errors.Join(logErr, fmt.Errorf("VM %s unreachable or dirty after the test (panic suspected; recover it manually): %w", e.address(), cleanupErr))
	}
	run.step("cleanup", "passed", "시험 모듈과 작업 디렉터리 제거 확인")
	var checkErr error
	if strings.TrimSpace(afterID) != guest.bootID {
		checkErr = fmt.Errorf("VM %s rebooted during the test (panic suspected)", e.address())
	} else {
		checkErr = checkKernelLog(run.mode, guest.baseline, afterLog, []string{guest.module, guest.previous})
	}
	if checkErr != nil {
		run.step("kernel_log", "failed", checkErr.Error())
	} else {
		run.step("kernel_log", "passed", "시험 시작 후 새 커널 로그만 검사")
	}
	return errors.Join(logErr, checkErr)
}

// testModule는 모듈과 필요한 이전 산출물을 게스트에 전송하고 모드별 적용 결과를 기록합니다.
func (m *Manager) testModule(ctx context.Context, e Endpoint, name string, artifacts ArtifactSet, module, previous string, run *testRun) error {
	testCtx, cancel := context.WithTimeout(ctx, duration(m.cfg.TestTimeout))
	defer cancel()
	negative := run.mode == "sb_on" && (m.cfg.NegativeSigTest == nil || *m.cfg.NegativeSigTest)
	if negative && artifacts.UnsignedPath == "" {
		run.step("negative_signature", "failed", "서명 전 원본이 없어 서명 강제를 검증할 수 없음")
		return fmt.Errorf("서명 전 원본이 없어 sb_on negative signature test를 수행할 수 없습니다")
	}
	workDir := "/tmp/" + name
	out, err := m.runner.Run(testCtx, e, "sudo -n rm -rf -- "+shellQuote(workDir)+" && mkdir -m 700 -- "+shellQuote(workDir), "")
	if err != nil {
		return fmt.Errorf("VM test directory: %w: %s", err, out)
	}
	if err := m.runner.Copy(testCtx, e, artifacts.ModulePath, workDir); err != nil {
		return fmt.Errorf("VM copy module: %w", err)
	}
	unsignedFile, previousFile := "", ""
	for _, input := range []struct{ path, subdir, filename string }{
		{artifacts.UnsignedPath, "unsigned", module + ".ko"},
		{artifacts.PreviousPath, "previous", previous + ".ko"},
	} {
		if input.path == "" || (input.subdir == "unsigned" && !negative) {
			continue
		}
		dir := workDir + "/" + input.subdir
		if out, err := m.runner.Run(testCtx, e, "mkdir -m 700 -- "+shellQuote(dir), ""); err != nil {
			return fmt.Errorf("VM artifact directory: %w: %s", err, out)
		}
		if err := m.runner.Copy(testCtx, e, input.path, dir); err != nil {
			return fmt.Errorf("VM copy %s module: %w", input.subdir, err)
		}
		file := dir + "/" + input.filename
		if filepath.Base(input.path) != input.filename {
			if out, err := m.runner.Run(testCtx, e, "mv -- "+shellQuote(dir+"/"+filepath.Base(input.path))+" "+shellQuote(file), ""); err != nil {
				return fmt.Errorf("VM artifact name: %w: %s", err, out)
			}
		}
		if input.subdir == "unsigned" {
			unsignedFile = file
		} else {
			previousFile = file
		}
	}
	args := []string{workDir + "/" + filepath.Base(artifacts.ModulePath), module, unsignedFile, previousFile, previous, run.mode, strconv.FormatBool(negative)}
	args = append(args, m.cfg.SmokeCmd...)
	for i := range args {
		args[i] = shellQuote(args[i])
	}
	out, err = m.runner.Run(testCtx, e, "sudo -n sh -s -- "+strings.Join(args, " "), moduleTestScript)
	err = errors.Join(err, run.scriptSteps(out, err))
	if writeErr := os.WriteFile(filepath.Join(m.logDir, name+".test.log"), []byte(out), 0o640); writeErr != nil {
		return errors.Join(err, writeErr)
	}
	if err != nil {
		return fmt.Errorf("VM module test %s failed: %w: %s", run.mode, err, out)
	}
	return nil
}

// waitBoot는 제한 시간 동안 SSH로 기대한 커널과 펌웨어 상태가 준비되는지 확인합니다.
func (m *Manager) waitBoot(ctx context.Context, e Endpoint, kernel, mode string, timeout time.Duration) error {
	bootCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last string
	for {
		probeCtx, probeCancel := context.WithTimeout(bootCtx, 15*time.Second)
		out, err := m.runner.Run(probeCtx, e, BootProbe(kernel), "")
		probeCancel()
		if err == nil {
			_, verr := VerifyBoot(out, kernel, mode)
			return verr
		}
		last = fmt.Sprintf("%v: %s", err, strings.TrimSpace(out))
		select {
		case <-bootCtx.Done():
			return fmt.Errorf("VM SSH boot timeout: %w (%s)", bootCtx.Err(), last)
		case <-time.After(m.PollInterval):
		}
	}
}

// BootProbe는 게스트에서 커널·펌웨어·Secure Boot·lockdown·sig_enforce를 한 줄씩 출력하는 명령입니다.
// 배포판 트랙 커널은 uname -r 대신 게스트의 kpctl-agent -identify로 식별합니다.
func BootProbe(kernel string) string {
	if _, ok := model.DistributionTrack(kernel); ok {
		return strings.Replace(bootProbeScript, "uname -r", "/usr/local/bin/kpctl-agent -identify", 1)
	}
	return bootProbeScript
}

// BootState는 BootProbe 출력에서 읽은 게스트 상태입니다.
type BootState struct {
	Kernel, Firmware, SecureBoot, Lockdown, SigEnforce string
}

// Mode는 펌웨어와 Secure Boot 상태에 맞는 시험 모드입니다. 판단할 수 없으면 빈 문자열입니다.
func (b BootState) Mode() string {
	switch {
	case b.Firmware == "bios":
		return "bios"
	case b.Firmware == "uefi" && b.SecureBoot == "on":
		return "sb_on"
	case b.Firmware == "uefi" && b.SecureBoot == "off":
		return "sb_off"
	}
	return ""
}

// ParseBoot는 BootProbe 출력의 다섯 값을 읽습니다.
func ParseBoot(out string) (BootState, error) {
	fields := strings.Fields(out)
	if len(fields) != 5 {
		return BootState{}, fmt.Errorf("VM boot probe must return kernel, firmware, secure_boot, lockdown, sig_enforce; got %q", out)
	}
	return BootState{Kernel: fields[0], Firmware: fields[1], SecureBoot: fields[2], Lockdown: fields[3], SigEnforce: fields[4]}, nil
}

// VerifyBoot는 BootProbe 출력이 kernel과 mode에 맞는지 확인합니다. 컨트롤러 시험과 시험 VM 준비가 같은 기준을 씁니다.
func VerifyBoot(out, kernel, mode string) (BootState, error) {
	state, err := ParseBoot(out)
	if err != nil {
		return state, err
	}
	if state.Kernel != kernel {
		return state, fmt.Errorf("VM kernel mismatch: got %s, want %s", state.Kernel, kernel)
	}
	wantFirmware, wantSB := "uefi", "off"
	if mode == "bios" {
		wantFirmware = "bios"
	}
	if mode == "sb_on" {
		wantSB = "on"
	}
	if state.Firmware != wantFirmware || state.SecureBoot != wantSB {
		return state, fmt.Errorf("VM firmware mismatch for %s: got %s/%s", mode, state.Firmware, state.SecureBoot)
	}
	// Ubuntu는 Secure Boot에서 외부 모듈 서명을 검증합니다:
	// https://documentation.ubuntu.com/security/security-features/platform-protections/secure-boot/
	// kernel/module/signing.c: module_sig_check는 sig_enforce 또는
	// security_locked_down(LOCKDOWN_MODULE_SIGNATURE)로 미서명 모듈을 거부합니다.
	if mode == "sb_on" && state.Lockdown != "integrity" && state.Lockdown != "confidentiality" && state.SigEnforce != "on" {
		return state, fmt.Errorf("이미지 설정 오류: sb_on이지만 서명 강제가 꺼져 있습니다 (lockdown=%s sig_enforce=%s). 모듈 문제가 아닌 VM 이미지 설정 문제", state.Lockdown, state.SigEnforce)
	}
	return state, nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
