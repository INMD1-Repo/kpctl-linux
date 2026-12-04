// 이 파일: 설치된 x86 커널 이미지를 풀어 실행 중인 커널의 GNU 빌드 ID와 대조합니다.
package agent

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"kpctl/internal/model"
)

// KernelImageCheck은 디스크 이미지가 바뀔 때만 빌드 ID를 다시 추출하고 보고할 때마다 실행 커널과 대조합니다.
type KernelImageCheck struct {
	info    os.FileInfo
	buildID string
}

// Verify는 부팅 디렉터리에서 대상 ABI의 커널 이미지를 찾아 실행 커널과 일치하는지 확인합니다.
func (c *KernelImageCheck) Verify(k *model.DistributionKernel, boot string) error {
	path := filepath.Join(boot, "vmlinuz-"+k.ABI)
	return c.verifyFile(k, path)
}

// verifyFile은 파일의 동일성·크기·수정 시각으로 캐시를 검증한 뒤 빌드 ID를 비교합니다.
func (c *KernelImageCheck) verifyFile(k *model.DistributionKernel, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("invalid kernel image %s", path)
	}
	if c.info == nil || !os.SameFile(info, c.info) || info.Size() != c.info.Size() || !info.ModTime().Equal(c.info.ModTime()) {
		id, err := kernelImageBuildID(f, info.Size())
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		c.info, c.buildID = info, id
	}
	if k.BuildID != c.buildID {
		return fmt.Errorf("installed %s %s build ID %s differs from running %s", k.ABI, k.Version, c.buildID, k.BuildID)
	}
	return nil
}

// kernelImageBuildID는 x86 부팅 헤더에서 압축 형식과 데이터 범위를 읽어 ELF의 GNU 빌드 ID를 추출합니다.
func kernelImageBuildID(image io.ReaderAt, size int64) (string, error) {
	const (
		headerMagicOffset     = 0x202
		protocolVersionOffset = 0x206
		setupSectorsOffset    = 0x1f1
		payloadOffsetField    = 0x248
		payloadLengthField    = 0x24c
		minProtocolVersion    = 0x208
		sectorBytes           = 512
		maxKernelELFBytes     = 512 << 20
	)
	// Linux x86 boot protocol 2.08, offsets relative to the protected-mode payload.
	var header [0x250]byte
	if _, err := image.ReadAt(header[:], 0); err != nil {
		return "", err
	}
	if string(header[headerMagicOffset:protocolVersionOffset]) != "HdrS" || binary.LittleEndian.Uint16(header[protocolVersionOffset:]) < minProtocolVersion {
		return "", fmt.Errorf("unsupported x86 boot header")
	}
	setup := int64(header[setupSectorsOffset])
	if setup == 0 {
		setup = 4
	}
	offset := (setup+1)*sectorBytes + int64(binary.LittleEndian.Uint32(header[payloadOffsetField:]))
	length := int64(binary.LittleEndian.Uint32(header[payloadLengthField:]))
	if length < 10 || offset+length > size {
		return "", fmt.Errorf("invalid compressed kernel extent")
	}
	var magic [6]byte
	if _, err := image.ReadAt(magic[:], offset); err != nil {
		return "", err
	}
	var trailer [4]byte
	if _, err := image.ReadAt(trailer[:], offset+length-4); err != nil {
		return "", err
	}
	expected := int64(binary.LittleEndian.Uint32(trailer[:]))
	if expected <= 0 || expected > maxKernelELFBytes {
		return "", fmt.Errorf("invalid kernel ELF size")
	}
	var program string
	switch {
	case bytes.HasPrefix(magic[:], []byte{0x1f, 0x8b}):
		program = "gzip"
	case bytes.Equal(magic[:], []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		program = "xz"
		length -= 4
	case bytes.HasPrefix(magic[:], []byte{0x28, 0xb5, 0x2f, 0xfd}):
		program = "zstd"
		length -= 4
	default:
		return "", fmt.Errorf("unsupported kernel compression")
	}
	return compressedKernelBuildID(image, program, offset, length, expected)
}

// compressedKernelBuildID는 헤더가 가리키는 압축 구간만 풀고 크기를 확인한 뒤 ELF 노트를 읽습니다.
func compressedKernelBuildID(image io.ReaderAt, program string, offset, length, expected int64) (string, error) {
	tmp, err := os.CreateTemp("", "kpctl-kernel-elf-*")
	if err != nil {
		return "", err
	}
	defer tmp.Close()
	if err := os.Remove(tmp.Name()); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "-dc")
	cmd.Stdin = io.NewSectionReader(image, offset, length)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err = cmd.Start(); err != nil {
		return "", err
	}
	n, copyErr := io.Copy(tmp, io.LimitReader(stdout, expected+1))
	if copyErr != nil || n != expected {
		cancel()
	}
	if err := cmd.Wait(); err != nil {
		return "", fmt.Errorf("%s kernel extraction: %w", program, err)
	}
	if copyErr != nil || n != expected {
		return "", fmt.Errorf("invalid kernel decompressed length %d", n)
	}
	f, err := elf.NewFile(tmp)
	if err != nil {
		return "", err
	}
	for _, sec := range f.Sections {
		if sec.Type == elf.SHT_NOTE && sec.Size <= 1<<20 {
			data, err := sec.Data()
			if err != nil {
				return "", err
			}
			if id, err := RunningBuildID(data); err == nil {
				return id, nil
			}
		}
	}
	return "", fmt.Errorf("installed ELF GNU build ID unavailable")
}
