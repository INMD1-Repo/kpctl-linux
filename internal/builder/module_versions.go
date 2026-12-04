// 이 파일: 모듈의 기본 및 확장 심볼 버전 섹션을 읽고 CRC를 대조합니다.
package builder

import (
	"bufio"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

func moduleVersions(f *elf.File) (map[string]uint32, string, error) {
	if crcs, names := f.Section("__version_ext_crcs"), f.Section("__version_ext_names"); crcs != nil || names != nil {
		if crcs == nil || names == nil {
			return nil, "", fmt.Errorf("확장 심볼 버전 섹션이 불완전합니다")
		}
		c, err := crcs.Data()
		if err != nil {
			return nil, "", err
		}
		n, err := names.Data()
		if err != nil {
			return nil, "", err
		}
		if len(c) == 0 || len(c)%4 != 0 {
			return nil, "", fmt.Errorf("확장 심볼 버전 길이가 일치하지 않습니다")
		}
		out := map[string]uint32{}
		for i := 0; i < len(c)/4; i++ {
			end := strings.IndexByte(string(n), 0)
			if end < 0 {
				return nil, "", fmt.Errorf("확장 심볼 이름이 잘렸습니다")
			}
			if err := addModuleVersion(out, string(n[:end]), f.ByteOrder.Uint32(c[i*4:])); err != nil {
				return nil, "", err
			}
			n = n[end+1:]
		}
		for _, padding := range n {
			if padding != 0 {
				return nil, "", fmt.Errorf("확장 심볼 이름 개수가 일치하지 않습니다")
			}
		}
		if f.Section("__versions") != nil {
			basic, _, err := basicModuleVersions(f)
			if err != nil {
				return nil, "", err
			}
			for name, crc := range basic {
				if extended, ok := out[name]; !ok || extended != crc {
					return nil, "", fmt.Errorf("기본·확장 심볼 버전 불일치: %s", name)
				}
			}
		}
		return out, "extended", nil
	}
	return basicModuleVersions(f)
}

func basicModuleVersions(f *elf.File) (map[string]uint32, string, error) {
	section := f.Section("__versions")
	if section == nil {
		return nil, "", fmt.Errorf("심볼 버전 섹션이 없습니다")
	}
	data, err := section.Data()
	if err != nil {
		return nil, "", err
	}
	relative, relErr := relativeModuleVersions(data, f.ByteOrder)
	classic, classicErr := classicModuleVersions(data, f.ByteOrder, f.Class)
	if relErr == nil && classicErr == nil {
		return nil, "", fmt.Errorf("심볼 버전 형식을 명확히 판별할 수 없습니다")
	}
	if relErr == nil {
		return relative, "relative", nil
	}
	if classicErr == nil {
		return classic, "classic", nil
	}
	return nil, "", fmt.Errorf("심볼 버전 해석 실패: 가변 길이=%v 고정 길이=%v", relErr, classicErr)
}

func addModuleVersion(out map[string]uint32, name string, crc uint32) error {
	if name == "" || strings.IndexFunc(name, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return fmt.Errorf("심볼 이름이 잘못됐습니다: %q", name)
	}
	if _, exists := out[name]; exists {
		return fmt.Errorf("중복 심볼 버전: %s", name)
	}
	out[name] = crc
	return nil
}

func relativeModuleVersions(data []byte, order binary.ByteOrder) (map[string]uint32, error) {
	out := map[string]uint32{}
	for off := 0; off < len(data); {
		if len(data)-off < 8 {
			return nil, fmt.Errorf("잘린 버전 레코드")
		}
		next, crc := int(order.Uint32(data[off:])), order.Uint32(data[off+4:])
		if next == 0 {
			for _, v := range data[off:] {
				if v != 0 {
					return nil, fmt.Errorf("잘못된 종료 레코드")
				}
			}
			if len(out) == 0 {
				return nil, fmt.Errorf("비어 있는 버전 정보")
			}
			return out, nil
		}
		if next < 12 || next%4 != 0 || next > len(data)-off {
			return nil, fmt.Errorf("잘못된 다음 레코드 위치")
		}
		name := data[off+8 : off+next]
		end := strings.IndexByte(string(name), 0)
		if end < 0 {
			return nil, fmt.Errorf("종료되지 않은 심볼 이름")
		}
		for _, v := range name[end:] {
			if v != 0 {
				return nil, fmt.Errorf("잘못된 심볼 패딩")
			}
		}
		if err := addModuleVersion(out, string(name[:end]), crc); err != nil {
			return nil, err
		}
		off += next
	}
	return nil, fmt.Errorf("종료 레코드가 없습니다")
}

func classicModuleVersions(data []byte, order binary.ByteOrder, class elf.Class) (map[string]uint32, error) {
	if len(data) == 0 || len(data)%64 != 0 {
		return nil, fmt.Errorf("고정 레코드 길이가 아닙니다")
	}
	width := 4
	if class == elf.ELFCLASS64 {
		width = 8
	} else if class != elf.ELFCLASS32 {
		return nil, fmt.Errorf("알 수 없는 ELF 클래스")
	}
	out := map[string]uint32{}
	for off := 0; off < len(data); off += 64 {
		crc := uint64(order.Uint32(data[off:]))
		if width == 8 {
			crc = order.Uint64(data[off:])
		}
		if crc > 0xffffffff {
			return nil, fmt.Errorf("심볼 CRC 범위를 벗어났습니다")
		}
		name := data[off+width : off+64]
		end := strings.IndexByte(string(name), 0)
		if end < 0 {
			return nil, fmt.Errorf("종료되지 않은 심볼 이름")
		}
		if err := addModuleVersion(out, string(name[:end]), uint32(crc)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func compareModuleVersions(versions map[string]uint32, reference string) error {
	refs := map[string]uint32{}
	scanner := bufio.NewScanner(strings.NewReader(reference))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		crc, err := strconv.ParseUint(fields[0], 0, 32)
		if err != nil {
			return fmt.Errorf("잘못된 대상 심볼 CRC: %w", err)
		}
		if old, exists := refs[fields[1]]; exists && old != uint32(crc) {
			return fmt.Errorf("대상 심볼 버전이 중복됩니다: %s", fields[1])
		}
		refs[fields[1]] = uint32(crc)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	for name, crc := range versions {
		if expected, ok := refs[name]; !ok || expected != crc {
			return fmt.Errorf("대상 커널 심볼 CRC 불일치: %s (%#x)", name, crc)
		}
	}
	return nil
}
