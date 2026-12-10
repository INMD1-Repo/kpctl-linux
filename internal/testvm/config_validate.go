// 이 파일: VM 시험에 쓰는 시간·자원·이미지·접속 설정과 외부 명령을 검증합니다.
package testvm

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var sshUserPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]*\$?$`)

const (
	minMemoryMiB = 128
	maxTCPPort   = 65535
	maxVMTimeout = 24 * time.Hour
)

// Validate는 기본값을 적용한 뒤 실행 설정·게스트·명령·키를 차례로 검증합니다.
func (c *Config) Validate() error {
	c.Defaults()
	if err := c.validateRuntime(); err != nil {
		return err
	}
	if err := c.validateImages(); err != nil {
		return err
	}
	if err := c.validateFixedVMs(); err != nil {
		return err
	}
	return c.validateCommandsAndKeys()
}

// validateRuntime은 시험 시간과 자원 한도, 펌웨어 모드와 SSH 연결 설정을 확인합니다.
func (c *Config) validateRuntime() error {
	if len(c.SmokeCmd) > 0 {
		if strings.TrimSpace(c.SmokeCmd[0]) == "" {
			return fmt.Errorf("test_vm.smoke_cmd executable is empty")
		}
		for _, arg := range c.SmokeCmd {
			if strings.ContainsRune(arg, '\x00') {
				return fmt.Errorf("test_vm.smoke_cmd contains a NUL byte")
			}
		}
	}
	for name, value := range map[string]string{"cmd_timeout": c.CmdTimeout, "boot_timeout": c.BootTimeout, "test_timeout": c.TestTimeout} {
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 || d > maxVMTimeout {
			return fmt.Errorf("test_vm.%s must be a positive duration up to 24h", name)
		}
	}
	if c.Memory < minMemoryMiB || c.CPUs < 1 || c.MaxConcurrent < 1 {
		return fmt.Errorf("test_vm memory must be >= 128, cpus and max_concurrent must be >= 1")
	}
	seen := map[string]bool{}
	for _, mode := range c.Modes {
		if !validMode(mode) || seen[mode] {
			return fmt.Errorf("test_vm.modes has invalid or duplicate mode %q", mode)
		}
		seen[mode] = true
	}
	ports := strings.Split(c.PortRange, "-")
	if len(ports) != 2 {
		return fmt.Errorf("test_vm.port_range must be START-END")
	}
	lo, err1 := strconv.Atoi(ports[0])
	hi, err2 := strconv.Atoi(ports[1])
	if err1 != nil || err2 != nil || lo < 1 || hi > maxTCPPort || hi < lo {
		return fmt.Errorf("test_vm.port_range must be within 1-65535")
	}
	if !sshUserPattern.MatchString(c.SSHUser) {
		return fmt.Errorf("test_vm.ssh_user is invalid")
	}
	return nil
}

// validateImages는 펌웨어별 디스크와 NVRAM 파일 조합을 확인합니다.
func (c *Config) validateImages() error {
	for kernel, images := range c.Images {
		if kernel == "" || len(images) == 0 {
			return fmt.Errorf("test_vm.images must specify a kernel and firmware images")
		}
		for mode, img := range images {
			if !validMode(mode) {
				return fmt.Errorf("test_vm.images[%s]: unknown firmware %q", kernel, mode)
			}
			if mode != "bios" && img.Vars == "" {
				return fmt.Errorf("test_vm.images[%s].%s.vars is required (disk and NVRAM are a pair)", kernel, mode)
			}
			if mode == "bios" && img.Vars != "" {
				return fmt.Errorf("test_vm.images[%s].bios.vars must be absent", kernel)
			}
			for name, path := range map[string]string{"disk": img.Disk, "vars": img.Vars} {
				if name == "vars" && mode == "bios" {
					continue
				}
				if err := regularFile(path); err != nil {
					return fmt.Errorf("test_vm.images[%s].%s.%s: %w", kernel, mode, name, err)
				}
			}
		}
	}
	return nil
}

// validateFixedVMs는 고정 VM의 접속 주소와 일회용 VM 설정과의 중복을 확인합니다.
func (c *Config) validateFixedVMs() error {
	for kernel, vms := range c.Fixed {
		if kernel == "" || len(vms) == 0 {
			return fmt.Errorf("test_vm.fixed must specify a kernel and firmware modes")
		}
		for mode, vm := range vms {
			if !validMode(mode) {
				return fmt.Errorf("test_vm.fixed[%s]: unknown firmware %q", kernel, mode)
			}
			if !validHost(vm.Host) || vm.Port < 0 || vm.Port > maxTCPPort {
				return fmt.Errorf("test_vm.fixed[%s].%s: invalid host or port", kernel, mode)
			}
			if _, both := c.Images[kernel][mode]; both {
				return fmt.Errorf("test_vm: %s/%s is in both fixed and images; choose one", kernel, mode)
			}
		}
	}
	return nil
}

// validateCommandsAndKeys는 일회용 VM 관리 명령과 사용 설정에 필요한 SSH 키를 확인합니다.
func (c *Config) validateCommandsAndKeys() error {
	for name, cmd := range map[string][]string{"create_cmd": c.CreateCmd, "delete_cmd": c.DeleteCmd, "console_log_cmd": c.ConsoleLogCmd, "list_cmd": c.ListCmd} {
		if len(cmd) == 0 {
			// The external commands serve only disposable (images) VMs.
			if c.Enabled && len(c.Images) > 0 {
				return fmt.Errorf("test_vm.%s is required", name)
			}
			continue
		}
		if strings.TrimSpace(cmd[0]) == "" {
			return fmt.Errorf("test_vm.%s executable is empty", name)
		}
		if _, err := commandArgs(cmd, Variables{}); err != nil {
			return fmt.Errorf("test_vm.%s: %w", name, err)
		}
	}
	if !c.Enabled {
		return nil
	}
	if len(c.Images) == 0 && len(c.Fixed) == 0 {
		return fmt.Errorf("test_vm.fixed or test_vm.images is required")
	}
	if err := regularFile(c.SSHKey); err != nil {
		return fmt.Errorf("test_vm.ssh_key: %w", err)
	}
	if c.SeedISO {
		if err := regularFile(c.SSHPublicKey); err != nil {
			return fmt.Errorf("test_vm.ssh_public_key: %w", err)
		}
	}
	return nil
}
