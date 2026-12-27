// 이 파일: 커널 모듈의 ELF 구조·라이브패치 재배치·대상 커널 정보를 검사합니다.
package klpcheck

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// include/uapi/linux/elf.h; the module loader leaves these relocations/symbols
// for livepatch to resolve, rather than resolving them during module loading.
const (
	elf64SymbolBytes                  = 24
	elf64RelaBytes                    = 24
	shfRelaLivepatch elf.SectionFlag  = 0x00100000
	shnLivepatch     elf.SectionIndex = 0xff20

	// 지원하는 비무작위화 x86-64 struct module의 앞부분 (include/linux/module.h).
	// state와 정렬 여백, list_head의 포인터 두 개, name[MODULE_NAME_LEN] 순서입니다.
	thisModuleSection = ".gnu.linkonce.this_module"
	moduleNameOffset  = 8 + 2*8
	modulePrefixSize  = moduleNameOffset + (64 - 8)
)

var moduleNameRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,55}$`)

// CheckFile은 모듈의 ELF 섹션을 검사합니다. 파일 끝에 서명이 붙은 모듈도 같은 방법으로 확인할 수 있습니다.
func CheckFile(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("커널 모듈 ELF 읽기 실패: %w", err)
	}
	defer f.Close()
	return Verify(f)
}

// CheckTarget는 ELF 검사에 더해 모듈 이름과 vermagic이 요청한 대상 커널과 일치하는지 확인합니다.
func CheckTarget(path, kernel, name string) error {
	if kernel == "" || name == "" {
		return fmt.Errorf("missing target kernel or module name")
	}
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := Verify(f); err != nil {
		return err
	}
	section := f.Section(".modinfo")
	if section == nil {
		return fmt.Errorf("missing .modinfo")
	}
	data, err := section.Data()
	if err != nil {
		return err
	}
	want := map[string]string{"name": name, "livepatch": "Y", "vermagic": kernel}
	seen := map[string]bool{}
	for _, entry := range strings.Split(string(data), "\x00") {
		k, v, ok := strings.Cut(entry, "=")
		expected, required := want[k]
		if !ok || !required {
			continue
		}
		if k == "vermagic" {
			v, _, _ = strings.Cut(v, " ")
		}
		if seen[k] || v != expected {
			return fmt.Errorf("module %s mismatch: got %q, expected %q", k, v, expected)
		}
		seen[k] = true
	}
	if len(seen) != len(want) {
		return fmt.Errorf("incomplete module identity")
	}
	return checkLoaderName(f, name)
}

// 실제 로더는 .modinfo가 아니라 struct module의 이름을 사용합니다. 상태·목록은
// 0이어야 하며 이름 앞뒤에 다른 문자열이 있거나 배치가 다르면 추측하지 않고 거부합니다.
func checkLoaderName(f *elf.File, name string) error {
	s := f.Section(thisModuleSection)
	if s == nil || s.Type != elf.SHT_PROGBITS || s.Flags&(elf.SHF_ALLOC|elf.SHF_WRITE) != elf.SHF_ALLOC|elf.SHF_WRITE {
		return fmt.Errorf("missing or invalid %s", thisModuleSection)
	}
	var got, want [modulePrefixSize]byte
	if _, err := io.ReadFull(s.Open(), got[:]); err != nil {
		return fmt.Errorf("%s: %w", thisModuleSection, err)
	}
	copy(want[moduleNameOffset:], name)
	if !moduleNameRE.MatchString(name) || got != want {
		return fmt.Errorf("%s module name or layout mismatch: expected %q", thisModuleSection, name)
	}
	return nil
}

// Verify는 x86-64 ELF 형식, 라이브패치 재배치 정보와 ftrace 위치표 참조를 검사합니다.
// https://docs.kernel.org/livepatch/module-elf-format.html
func Verify(f *elf.File) error {
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Machine != elf.EM_X86_64 || f.Type != elf.ET_REL {
		return fmt.Errorf("지원하지 않는 모듈 ELF 형식: %s %s %s %s", f.Class, f.Data, f.Machine, f.Type)
	}
	symtab, err := symbolTable(f)
	if err != nil {
		return err
	}
	syms, err := f.Symbols() // debug/elf omits symbol zero.
	if err != nil {
		return fmt.Errorf("ELF 심볼 해석 실패: %w", err)
	}
	for _, sym := range syms {
		if sym.Section != shnLivepatch {
			continue
		}
		// The kernel documentation describes external symbols, with zero-size
		// examples, but does NOT explicitly require st_size == 0. Keep this
		// conservative guard: 7.0.0-28 v7-v9 converted defined functions into
		// SHN_LIVEPATCH symbols while retaining their size, corrupting ftrace.
		// Nonzero size alone is not proof of a function body or a universal ABI rule.
		if sym.Size != 0 {
			return fmt.Errorf("Size≠0 livepatch 심볼 (klp-build 도구 결함 의심): %s", sym.Name)
		}
		if !validLivepatchSymbol(sym.Name) {
			return fmt.Errorf("잘못된 livepatch 심볼 이름 또는 sympos: %q", sym.Name)
		}
	}
	return verifyRelocations(f, symtab, syms)
}

// kernel/livepatch/core.c의 klp_resolve_symbols가 읽는 객체명·심볼명·순번 형식입니다.
// 심볼명에는 .isra.0 같은 접미사가 올 수 있습니다. 원본 kallsyms의 실제 순서는 검사하지 않습니다.
func validLivepatchSymbol(name string) bool {
	rest, ok := strings.CutPrefix(name, ".klp.sym.")
	if !ok {
		return false
	}
	object, rest, ok := strings.Cut(rest, ".")
	if !ok || !moduleNameRE.MatchString(object) {
		return false
	}
	symbol, pos, ok := strings.Cut(rest, ",")
	if !ok || symbol == "" || len(symbol) > 511 || strings.ContainsAny(symbol, " \t\r\n") {
		return false
	}
	_, err := strconv.ParseUint(pos, 10, 64)
	return err == nil
}

// symbolTable은 중복된 섹션 이름을 거부하고 심볼 테이블과 연결된 문자열 테이블을 확인합니다.
func symbolTable(f *elf.File) (*elf.Section, error) {
	var symtab *elf.Section
	names := map[string]bool{}
	for _, s := range f.Sections {
		if s.Name != "" && names[s.Name] {
			return nil, fmt.Errorf("중복 ELF 섹션: %s", s.Name)
		}
		names[s.Name] = true
		if s.Type != elf.SHT_SYMTAB {
			continue
		}
		if symtab != nil || s.Entsize != elf64SymbolBytes || s.Size%elf64SymbolBytes != 0 || s.Size < elf64SymbolBytes || int(s.Link) >= len(f.Sections) || f.Sections[s.Link].Type != elf.SHT_STRTAB {
			return nil, fmt.Errorf("잘못된 ELF 심볼 테이블: %s", s.Name)
		}
		symtab = s
	}
	if symtab == nil {
		return nil, fmt.Errorf("ELF 심볼 테이블이 없습니다")
	}
	return symtab, nil
}

// verifyRelocations는 재배치 대상·심볼과 패치 객체 목록이 일치하는지 확인합니다.
func verifyRelocations(f *elf.File, symtab *elf.Section, syms []elf.Symbol) error {
	relocs := map[*elf.Section][]elf.Rela64{}
	objects := map[string]bool{}
	for _, s := range f.Sections {
		rest, klp := strings.CutPrefix(s.Name, ".klp.rela.")
		if s.Name == ".klp.rela" || s.Flags&shfRelaLivepatch != 0 && !klp {
			return fmt.Errorf("잘못된 livepatch 재배치 섹션 이름: %s", s.Name)
		}
		if klp {
			obj, section, ok := strings.Cut(rest, ".")
			if !ok || section == "" || obj != "vmlinux" && !moduleNameRE.MatchString(obj) {
				return fmt.Errorf("잘못된 klp 재배치 섹션 대상 이름: %s", s.Name)
			}
			if s.Type != elf.SHT_RELA || s.Flags&(elf.SHF_ALLOC|shfRelaLivepatch) != elf.SHF_ALLOC|shfRelaLivepatch {
				return fmt.Errorf("klp 재배치 섹션은 SHT_RELA, SHF_ALLOC, SHF_RELA_LIVEPATCH 가 필요합니다: %s", s.Name)
			}
			objects[obj] = true
		}
		if s.Type == elf.SHT_REL {
			return fmt.Errorf("x86-64 모듈의 예상 밖 SHT_REL 섹션: %s", s.Name)
		}
		if s.Type != elf.SHT_RELA {
			continue
		}
		if s.Entsize != elf64RelaBytes || s.Size%elf64RelaBytes != 0 || int(s.Link) >= len(f.Sections) || f.Sections[s.Link] != symtab || s.Info == 0 || int(s.Info) >= len(f.Sections) {
			return fmt.Errorf("잘못된 ELF 재배치 섹션: %s", s.Name)
		}
		data, err := s.Data()
		if err != nil {
			return fmt.Errorf("ELF 재배치 읽기 실패 (%s): %w", s.Name, err)
		}
		target := f.Sections[s.Info]
		if klp {
			_, section, _ := strings.Cut(rest, ".")
			if section != target.Name && "."+section != target.Name {
				return fmt.Errorf("klp 재배치 섹션 이름과 대상 섹션이 다릅니다: %s → %s", s.Name, target.Name)
			}
		}
		entries, err := relocationEntries(s, target, data, syms, klp)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			relocs[s] = entries
		}
	}
	listed, err := objectNames(f, syms, relocs)
	if err != nil {
		return err
	}
	for obj := range objects {
		if obj != "vmlinux" && !listed[obj] {
			return fmt.Errorf("klp 재배치 대상 %s 가 패치 객체 목록에 없습니다", obj)
		}
	}
	return nil
}

// relocationEntries는 각 참조의 범위와 심볼 종류를 확인하고 ftrace 위치표가 패치 심볼을 가리키면 거부합니다.
func relocationEntries(section, target *elf.Section, data []byte, syms []elf.Symbol, klp bool) ([]elf.Rela64, error) {
	var entries []elf.Rela64
	ftrace := target.Name == "__mcount_loc" || target.Name == "__patchable_function_entries"
	for off := 0; off < len(data); off += elf64RelaBytes {
		e := elf.Rela64{
			Off:    binary.LittleEndian.Uint64(data[off:]),
			Info:   binary.LittleEndian.Uint64(data[off+8:]),
			Addend: int64(binary.LittleEndian.Uint64(data[off+16:])),
		}
		index := e.Info >> 32
		if index > uint64(len(syms)) || e.Off >= target.Size {
			return nil, fmt.Errorf("ELF 재배치의 심볼 인덱스 또는 위치가 범위 밖입니다: %s", section.Name)
		}
		if target.Name == thisModuleSection && e.Off < modulePrefixSize {
			return nil, fmt.Errorf("%s 모듈 이름 영역의 재배치는 허용하지 않습니다", thisModuleSection)
		}
		live := index != 0 && syms[index-1].Section == shnLivepatch
		if ftrace && live {
			return nil, fmt.Errorf("ftrace 위치표가 livepatch 심볼을 참조합니다: %s → %s", target.Name, syms[index-1].Name)
		}
		if klp && !live {
			return nil, fmt.Errorf("klp 재배치가 SHN_LIVEPATCH 심볼을 참조하지 않습니다: %s", section.Name)
		}
		entries = append(entries, e)
	}
	return entries, nil
}
