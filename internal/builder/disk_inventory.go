// 이 파일: 빌드 서버에 남아 있는 커널별 입력과 캐시를 조사합니다.
package builder

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/model"
)

func (b *Builder) ownKernel(kernel string) bool {
	s := model.LTSForKernel(kernel)
	return s != nil && s.Codename == b.cfg.Series && genericABI.MatchString(kernel)
}

// 등록 호스트 목록과 별개로 디버그 입력·소스·시험 기록·봉인 캐시에서 남아 있는 커널을 찾습니다.
func (b *Builder) kernelDataInventory() ([]string, error) {
	seen := map[string]bool{}
	add := func(kernel string) {
		if b.ownKernel(kernel) {
			seen[kernel] = true
		}
	}
	for kernel := range b.purgePending {
		add(kernel)
	}
	if err := b.collectKernelDirectories(add); err != nil {
		return nil, err
	}
	trials, err := filepath.Glob(filepath.Join(b.cfg.WorkDir, "trial-*", "out", "environment-request.json"))
	if err != nil {
		return nil, err
	}
	for _, path := range trials {
		var req struct {
			Kernel KernelConfig `json:"kernel"`
		}
		data, err := os.ReadFile(path)
		if err == nil && json.Unmarshal(data, &req) == nil {
			add(req.Kernel.Kernel)
		}
	}
	var inventoryErr error
	if s := b.cfg.Sandbox; s != nil {
		args := []string{"kernel-inventory"}
		if s.ProfilesDir != "" {
			args = append(args, "--profiles-dir", s.ProfilesDir)
		}
		if s.Profile != "" {
			args = append(args, "--profile", s.Profile)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, s.Helper, args...)
		killProcessGroup(cmd)
		out, err := b.commandOutput(cmd)
		if err != nil {
			inventoryErr = err
		} else {
			var res struct {
				Kernels []string `json:"kernels"`
			}
			inventoryErr = json.Unmarshal([]byte(strings.TrimSpace(lastLines(string(out), 1))), &res)
			for _, kernel := range res.Kernels {
				add(kernel)
			}
		}
	}
	var kernels []string
	for kernel := range seen {
		kernels = append(kernels, kernel)
	}
	sort.Slice(kernels, func(i, j int) bool {
		a, _ := strconv.Atoi(genericABI.FindStringSubmatch(kernels[i])[1])
		c, _ := strconv.Atoi(genericABI.FindStringSubmatch(kernels[j])[1])
		return a < c
	})
	return kernels, inventoryErr
}

// 디버그 심볼과 소스, 헤더, 모듈 경로에서 커널 이름을 찾습니다.
func (b *Builder) collectKernelDirectories(add func(string)) error {
	headers := b.headersRoot
	if headers == "" {
		headers = "/usr/src"
	}
	modules := b.modulesRoot
	if modules == "" {
		modules = "/lib/modules"
	}
	for _, p := range []struct{ dir, prefix string }{{b.cfg.DebugDir, "vmlinux-"}, {filepath.Join(b.cfg.WorkDir, "src"), ""}, {headers, "linux-headers-"}, {modules, ""}} {
		if p.dir == "" {
			continue
		}
		entries, err := os.ReadDir(p.dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), p.prefix) {
				add(strings.TrimPrefix(entry.Name(), p.prefix))
			}
		}
	}
	return nil
}
