// 이 파일: 빌드된 ELF 모듈의 대상 커널과 vermagic 및 심볼 CRC를 검증합니다.
package builder

import (
	"context"
	"debug/elf"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"kpctl/internal/klpcheck"
	"kpctl/internal/model"
)

// verifyModule 은 도구의 성공 여부와 별도로 실제 ELF·타깃 ABI·심볼 CRC 를 확인합니다.
// Ubuntu 의 가변 길이 __versions 는 예전 libkmod 로 읽을 수 없어 직접 해석합니다.
func (b *Builder) verifyModule(k KernelConfig, out buildOutput) (string, error) {
	return verifyWithInputs(k.Kernel, out, filepath.Join(b.cfg.BootDir, "config-"+k.Kernel), "", []string{filepath.Join("/usr/src/linux-headers-"+k.Kernel, "Module.symvers"), filepath.Join("/lib/modules", k.Kernel, "build/Module.symvers")})
}

// VerifyDistributionModule은 네이티브 빌더의 모듈을 공식 커널 설정과 참조 모듈로 검증합니다.
func VerifyDistributionModule(track string, version int, path, config, symvers, reference string) (string, error) {
	k, ok := model.DistributionTrack(track)
	if !ok || k.BuildBlock() != "" || version == 0 || reference == "" {
		return "", fmt.Errorf("invalid native module target")
	}
	return verifyWithInputs(k.ABI, buildOutput{ModulePath: path, ModuleName: model.NativeModuleName(track, version)}, config, reference, []string{symvers})
}

// verifyWithInputs는 실행 도구와 독립적으로 ELF 구조와 대상 커널의 ABI 일치를 확인합니다.
func verifyWithInputs(kernel string, out buildOutput, configPath, referencePath string, symvers []string) (string, error) {
	f, err := elf.Open(out.ModulePath)
	if err != nil {
		return "", fmt.Errorf("커널 모듈 ELF 읽기 실패: %w", err)
	}
	defer f.Close()
	if f.Type != elf.ET_REL {
		return "", fmt.Errorf("재배치 가능한 커널 모듈이 아닙니다: %s", f.Type)
	}
	machines := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64, "ppc64le": elf.EM_PPC64, "s390x": elf.EM_S390}
	if machine, ok := machines[runtime.GOARCH]; !ok || f.Machine != machine {
		return "", fmt.Errorf("빌드 서버와 모듈의 아키텍처가 다릅니다: %s", f.Machine)
	}
	info, err := readModuleInfo(f)
	if err != nil {
		return "", err
	}
	magic := strings.Fields(info["vermagic"])
	if len(magic) == 0 || magic[0] != kernel || info["name"] != out.ModuleName || info["livepatch"] != "Y" {
		return "", fmt.Errorf("모듈 정보 불일치: name=%q vermagic=%q livepatch=%q (대상 %s/%s)", info["name"], info["vermagic"], info["livepatch"], out.ModuleName, kernel)
	}
	if err := klpcheck.Verify(f); err != nil {
		return "", err
	}
	config, err := os.ReadFile(configPath)
	if err != nil {
		return "", fmt.Errorf("대상 커널 설정을 읽을 수 없습니다: %w", err)
	}
	if referencePath != "" && !strings.Contains("\n"+string(config)+"\n", "\nCONFIG_LIVEPATCH=y\n") {
		return "", fmt.Errorf("정식 대상 커널의 CONFIG_LIVEPATCH=y가 필요합니다")
	}
	wantVersions := strings.Contains("\n"+string(config)+"\n", "\nCONFIG_MODVERSIONS=y\n")
	if err := verifyVermagicFlags(magic[1:], string(config)); err != nil {
		return "", err
	}
	if !wantVersions && referencePath == "" {
		return fmt.Sprintf("모듈 검증: %s %s livepatch=Y\n", out.ModuleName, info["vermagic"]), nil
	}
	var referenceMagic string
	if referencePath != "" {
		referenceMagic, err = readVermagic(kernel, referencePath)
	} else {
		referenceMagic, err = targetModuleVermagic(kernel)
	}
	if err != nil {
		return "", err
	}
	if info["vermagic"] != referenceMagic {
		return "", fmt.Errorf("대상 정식 모듈의 전체 vermagic 과 다릅니다: %q != %q", info["vermagic"], referenceMagic)
	}
	if !wantVersions {
		return fmt.Sprintf("모듈 검증: %s %s livepatch=Y\n", out.ModuleName, info["vermagic"]), nil
	}
	return verifyModuleSymbolVersions(f, out.ModuleName, info["vermagic"], referencePath, symvers)
}

// 모듈 이름과 버전 및 라이브패치 표시가 서로 충돌하는지 확인합니다.
func readModuleInfo(f *elf.File) (map[string]string, error) {
	section := f.Section(".modinfo")
	if section == nil {
		return nil, fmt.Errorf(".modinfo 가 없습니다")
	}
	data, err := section.Data()
	if err != nil {
		return nil, err
	}
	info := map[string]string{}
	for _, entry := range strings.Split(string(data), "\x00") {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if old, exists := info[key]; exists && old != value && (key == "name" || key == "vermagic" || key == "livepatch") {
			return nil, fmt.Errorf("중복된 모듈 정보가 일치하지 않습니다: %s", key)
		}
		info[key] = value
	}
	return info, nil
}

// 모듈이 참조하는 심볼 버전을 대상 커널의 Module.symvers와 대조합니다.
func verifyModuleSymbolVersions(f *elf.File, name, vermagic, referencePath string, symvers []string) (string, error) {
	versions, format, err := moduleVersions(f)
	if err != nil {
		return "", err
	}
	if referencePath != "" {
		symbols, err := f.Symbols()
		if err != nil {
			return "", err
		}
		for _, symbol := range symbols {
			if symbol.Section == elf.SHN_UNDEF && elf.ST_BIND(symbol.Info) == elf.STB_GLOBAL {
				if _, ok := versions[symbol.Name]; !ok {
					return "", fmt.Errorf("모듈에서 참조하는 외부 심볼의 CRC가 없습니다: %s", symbol.Name)
				}
			}
		}
	}
	var reference []byte
	for _, path := range symvers {
		reference, err = os.ReadFile(path)
		if err == nil {
			break
		}
	}
	if err != nil {
		return "", fmt.Errorf("대상 커널의 Module.symvers 가 필요합니다: %w", err)
	}
	if err := compareModuleVersions(versions, string(reference)); err != nil {
		return "", err
	}
	return fmt.Sprintf("모듈 검증: %s %s livepatch=Y 심볼 CRC %d건 (%s)\n", name, vermagic, len(versions), format), nil
}

func verifyVermagicFlags(flags []string, config string) error {
	enabled := func(key string) bool { return strings.Contains("\n"+config+"\n", "\n"+key+"=y\n") }
	want := map[string]bool{
		"SMP": enabled("CONFIG_SMP"), "mod_unload": enabled("CONFIG_MODULE_UNLOAD"),
		"modversions": enabled("CONFIG_MODVERSIONS"), "preempt_rt": enabled("CONFIG_PREEMPT_RT"),
		"preempt": enabled("CONFIG_PREEMPT_BUILD") && !enabled("CONFIG_PREEMPT_RT"),
	}
	seen := map[string]bool{}
	for _, flag := range flags {
		if seen[flag] {
			return fmt.Errorf("중복 vermagic 플래그: %s", flag)
		}
		seen[flag] = true
	}
	for flag, required := range want {
		if seen[flag] != required {
			return fmt.Errorf("대상 커널 설정과 vermagic 플래그가 다릅니다: %s", flag)
		}
	}
	return nil
}

// 헤더로 빌드한 결과끼리만 비교하지 않고 설치된 정식 커널 모듈을 기준으로 삼습니다.
func targetModuleVermagic(kernel string) (string, error) {
	var module string
	err := filepath.WalkDir(filepath.Join("/lib/modules", kernel, "kernel"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() && (strings.HasSuffix(path, ".ko") || strings.HasSuffix(path, ".ko.zst") || strings.HasSuffix(path, ".ko.xz") || strings.HasSuffix(path, ".ko.gz")) {
			module = path
			return fs.SkipAll
		}
		return nil
	})
	if err != nil || module == "" {
		return "", fmt.Errorf("대상 정식 커널 모듈이 필요합니다: %s (%v)", kernel, err)
	}
	return readVermagic(kernel, module)
}

func readVermagic(kernel, module string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "modinfo", "-F", "vermagic", module).Output()
	if err != nil {
		return "", fmt.Errorf("정식 모듈 vermagic 확인 실패: %w", err)
	}
	// modinfo 가 추가하는 개행만 제거합니다. vermagic 자체의 끝 공백은 보존합니다.
	magic := strings.TrimSuffix(string(out), "\n")
	if fields := strings.Fields(magic); len(fields) == 0 || fields[0] != kernel {
		return "", fmt.Errorf("정식 모듈의 대상 버전이 다릅니다: %q", magic)
	}
	return magic, nil
}
