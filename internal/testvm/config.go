// 이 파일: 시험 VM 설정의 기본값과 펌웨어 선택·외부 명령 인자를 관리합니다.

// Package testvm은 외부 명령으로 시험 VM을 관리하므로 특정 하이퍼바이저 API에 의존하지 않습니다.
package testvm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"text/template"
	"time"

	"kpctl/internal/model"
)

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// AllModes는 펌웨어 상태를 특정할 수 없을 때 실행할 시험 모드의 순서입니다.
var AllModes = []string{"sb_on", "sb_off", "bios"}

// Modes는 펌웨어 모드의 명시적 목록이나 JSON의 자동 선택 값 "auto"를 받습니다.
type Modes []string

// UnmarshalJSON은 자동 선택을 nil로 기록하고 직접 지정한 펌웨어 모드 목록은 순서를 유지합니다.
func (m *Modes) UnmarshalJSON(b []byte) error {
	if string(b) == `"auto"` {
		*m = nil
		return nil
	}
	var modes []string
	if err := json.Unmarshal(b, &modes); err != nil {
		return fmt.Errorf("modes must be \"auto\" or an array of firmware modes")
	}
	*m = modes
	return nil
}

// Image는 일회용 VM에 사용할 디스크와 펌웨어 변수 파일을 지정합니다.
type Image struct {
	Disk string `json:"disk"`
	Vars string `json:"vars,omitempty"`
}

// FixedVM은 운영자가 상시 실행하는 게스트의 접속 주소입니다. 시험 후에는 게스트를 원래 상태로 정리합니다.
type FixedVM struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

// Config는 고정·일회용 시험 VM의 자원과 부팅·접속·정리 방법을 지정합니다.
type Config struct {
	Enabled         bool                          `json:"enabled"`
	Modes           Modes                         `json:"modes"`
	Fixed           map[string]map[string]FixedVM `json:"fixed"`
	Images          map[string]map[string]Image   `json:"images"`
	CreateCmd       []string                      `json:"create_cmd"`
	DeleteCmd       []string                      `json:"delete_cmd"`
	ConsoleLogCmd   []string                      `json:"console_log_cmd"`
	ListCmd         []string                      `json:"list_cmd"`
	CmdTimeout      string                        `json:"cmd_timeout"`
	BootTimeout     string                        `json:"boot_timeout"`
	TestTimeout     string                        `json:"test_timeout"`
	Memory          int                           `json:"memory"`
	CPUs            int                           `json:"cpus"`
	MaxConcurrent   int                           `json:"max_concurrent"`
	AllowTCG        bool                          `json:"allow_tcg"`
	ListenAddr      string                        `json:"listen_addr"`
	PortRange       string                        `json:"port_range"`
	SeedISO         bool                          `json:"seed_iso"`
	SSHUser         string                        `json:"ssh_user"`
	SSHKey          string                        `json:"ssh_key"`
	SSHPublicKey    string                        `json:"ssh_public_key"`
	NegativeSigTest *bool                         `json:"negative_sig_test,omitempty"`
	SmokeCmd        []string                      `json:"smoke_cmd,omitempty"`
}

// Defaults는 명시하지 않은 VM 자원, 제한 시간, SSH 접속 설정을 채웁니다.
func (c *Config) Defaults() {
	if c.CmdTimeout == "" {
		c.CmdTimeout = "3m"
	}
	if c.BootTimeout == "" {
		c.BootTimeout = "3m"
	}
	if c.TestTimeout == "" {
		c.TestTimeout = "5m"
	}
	if c.Memory == 0 {
		c.Memory = 4096
	}
	if c.CPUs == 0 {
		c.CPUs = 2
	}
	if c.MaxConcurrent == 0 {
		c.MaxConcurrent = 2
	}
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1"
	}
	if c.PortRange == "" {
		c.PortRange = "2200-2299"
	}
	if c.SSHUser == "" {
		c.SSHUser = "ubuntu"
	}
}

func validMode(mode string) bool {
	return mode == "sb_on" || mode == "sb_off" || mode == "bios"
}

func validHost(host string) bool {
	return net.ParseIP(host) != nil || hostPattern.MatchString(host)
}

func regularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", path)
	}
	return nil
}

// SelectModes는 지연된 보고를 포함해 커널별 호스트 상태로 필요한 시험 모드를 고릅니다. 정보가 불확실하면 모든 모드를 사용합니다.
func SelectModes(configured Modes, fleet []model.HostStatus) []string {
	if len(configured) > 0 {
		return append([]string(nil), configured...)
	}
	needed := map[string]bool{}
	for _, h := range fleet {
		switch h.Firmware {
		case "bios":
			needed["bios"] = true
		case "uefi":
			switch h.SecureBoot {
			case "on":
				needed["sb_on"] = true
			case "off":
				needed["sb_off"] = true
			default:
				return append([]string(nil), AllModes...)
			}
		default:
			return append([]string(nil), AllModes...)
		}
	}
	if len(needed) == 0 {
		return append([]string(nil), AllModes...)
	}
	var modes []string
	for _, mode := range AllModes {
		if needed[mode] {
			modes = append(modes, mode)
		}
	}
	return modes
}

// Variables는 셸을 거치지 않고 VM 관리 명령의 각 인자에 치환할 값을 담습니다.
type Variables struct {
	Name, Disk, Vars, Firmware, ID string
	Memory, CPUs                   int
}

func commandArgs(command []string, vars Variables) ([]string, error) {
	args := make([]string, len(command))
	for i, arg := range command {
		t, err := template.New("argument").Option("missingkey=error").Parse(arg)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := t.Execute(&buf, vars); err != nil {
			return nil, err
		}
		args[i] = buf.String()
	}
	return args, nil
}

func duration(value string) time.Duration {
	d, _ := time.ParseDuration(value)
	return d
}
