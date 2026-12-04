// 이 파일: 격리 빌드의 프로파일과 자원 및 시간 제한을 검증합니다.
package builder

import (
	"fmt"
	"path/filepath"
	"time"
)

const maxSandboxTimeoutMinutes = 24 * 60

// 격리 프로파일을 선택하고 준비 도우미가 사용할 값의 범위를 검사합니다.
func (cfg *Config) configureSandbox() error {
	if cfg.Sandbox == nil {
		return nil
	}
	if cfg.Sandbox.RetentionDays == 0 {
		cfg.Sandbox.RetentionDays = 14
	}
	if cfg.Sandbox.RetentionDays < 1 || cfg.Sandbox.RetentionDays > 3650 {
		return fmt.Errorf("sandbox.retention_days는 1~3650일이어야 합니다")
	}
	if cfg.Sandbox.AutoPrepare == nil {
		enabled := cfg.Sandbox.ProfilesDir != ""
		cfg.Sandbox.AutoPrepare = &enabled
	}
	if cfg.Sandbox.Prepare == nil {
		cfg.Sandbox.Prepare = &SandboxPreparation{}
	}
	if err := cfg.Sandbox.Prepare.configure(); err != nil {
		return err
	}
	if cfg.BuildTimeoutMinutes < 1 || cfg.BuildTimeoutMinutes > maxSandboxTimeoutMinutes || cfg.Jobs < 0 {
		return fmt.Errorf("격리 빌드 시간은 1~1440분, jobs는 0 이상이어야 합니다")
	}
	if (cfg.Sandbox.Profile == "") == (cfg.Sandbox.ProfilesDir == "") ||
		(cfg.Sandbox.Profile != "" && !filepath.IsAbs(cfg.Sandbox.Profile)) ||
		(cfg.Sandbox.ProfilesDir != "" && !filepath.IsAbs(cfg.Sandbox.ProfilesDir)) {
		return fmt.Errorf("sandbox.profile 또는 profiles_dir 중 하나의 절대 경로를 지정하세요")
	}
	if cfg.Sandbox.Helper == "" {
		cfg.Sandbox.Helper = "/usr/local/libexec/kpctl-build-environment"
	}
	if !filepath.IsAbs(cfg.Sandbox.Helper) || (cfg.Sandbox.WorkerBinary != "" && !filepath.IsAbs(cfg.Sandbox.WorkerBinary)) {
		return fmt.Errorf("sandbox helper·worker_binary는 절대 경로여야 합니다")
	}
	return nil
}

// 프로파일 생성에 사용할 스냅샷과 캐시 및 자원 한도를 확정합니다.
func (p *SandboxPreparation) configure() error {
	if p.MemoryMiB == 0 {
		p.MemoryMiB = 12288
	}
	if p.PIDs == 0 {
		p.PIDs = 4096
	}
	if p.MinFreeGiB == 0 {
		p.MinFreeGiB = 60
	}
	if p.CacheGiB == nil {
		p.CacheGiB = intp(20)
	}
	if p.CacheTotalGiB == 0 {
		p.CacheTotalGiB = 40
	}
	if p.Snapshot == "" {
		p.Snapshot = "auto"
	}
	if p.Snapshot != "auto" && p.Snapshot != "none" {
		if _, err := time.Parse("20060102T150405Z", p.Snapshot); err != nil {
			return fmt.Errorf("sandbox.prepare.snapshot ID가 잘못됐습니다: %w", err)
		}
	}
	if n := p.SnapshotTimeoutMinutes; n != nil && (*n < 1 || *n > maxSandboxTimeoutMinutes) {
		return fmt.Errorf("sandbox.prepare.snapshot_timeout_minutes는 1~1440분이어야 합니다")
	}
	if n := p.ImageTimeoutMinutes; n != nil && (*n < 10 || *n > maxSandboxTimeoutMinutes) {
		return fmt.Errorf("sandbox.prepare.image_timeout_minutes는 10~1440분이어야 합니다")
	}
	if p.MemoryMiB < 1024 || p.MemoryMiB > 1048576 || p.PIDs < 128 || p.PIDs > 32768 || p.MinFreeGiB < 8 || p.MinFreeGiB > 65536 ||
		*p.CacheGiB < 0 || *p.CacheGiB > 1024 || p.CacheTotalGiB < *p.CacheGiB || p.CacheTotalGiB > 4096 || (p.Sources != "" && !filepath.IsAbs(p.Sources)) {
		return fmt.Errorf("sandbox.prepare 자원 한도·sources 경로가 잘못됐습니다")
	}
	return nil
}
