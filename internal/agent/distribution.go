// 이 파일: 배포판 패키지와 실행 커널의 GNU 빌드 ID를 대조해 커널을 식별합니다.
package agent

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"kpctl/internal/model"
)

// RunningBuildID는 디스크 이미지가 교체된 뒤에도 실행 중인 커널을 식별하도록 메모리의 GNU 노트에서 빌드 ID를 읽습니다.
func RunningBuildID(notes []byte) (string, error) {
	const (
		noteHeaderBytes = 12
		gnuBuildIDNote  = 3
		sha1Bytes       = 20
	)
	for len(notes) >= noteHeaderBytes {
		nameBytes := int64(binary.LittleEndian.Uint32(notes))
		descriptorBytes := int64(binary.LittleEndian.Uint32(notes[4:]))
		noteType := binary.LittleEndian.Uint32(notes[8:])
		// ELF 노트의 이름과 설명은 각각 4바이트 경계에 맞춰 저장됩니다.
		descriptorStart := noteHeaderBytes + ((nameBytes + 3) &^ 3)
		nextNote := descriptorStart + ((descriptorBytes + 3) &^ 3)
		if nextNote > int64(len(notes)) {
			break
		}
		if nameBytes == 4 && noteType == gnuBuildIDNote && descriptorBytes == sha1Bytes && string(notes[noteHeaderBytes:noteHeaderBytes+4]) == "GNU\x00" {
			descriptor := notes[descriptorStart : descriptorStart+descriptorBytes]
			return hex.EncodeToString(descriptor), nil
		}
		notes = notes[nextNote:]
	}
	return "", fmt.Errorf("running kernel GNU build ID unavailable")
}

func readDistroRelease(distroPath string) (map[string]string, error) {
	if distroPath == "" {
		distroPath = "/etc/os-release"
	}
	b, err := os.ReadFile(distroPath)
	if err != nil {
		return nil, err
	}
	osinfo := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if ok {
			osinfo[key] = strings.Trim(val, "\"'")
		}
	}
	return osinfo, nil
}

// IdentifyKernel은 배포판과 설치 패키지를 실행 커널에 대조하고 네이티브 빌드에 필요한 정보를 수집합니다.
func IdentifyKernel(abi, notesPath, distroPath, versionPath string) (*model.DistributionKernel, error) {
	osinfo, err := readDistroRelease(distroPath)
	if err != nil {
		return nil, err
	}
	if osinfo["ID"] == "ubuntu" {
		if model.LTSForKernel(abi) == nil {
			return nil, fmt.Errorf("unsupported Ubuntu kernel %s", abi)
		}
		return nil, nil
	}
	k := &model.DistributionKernel{Distro: osinfo["ID"], Release: osinfo["VERSION_ID"], Arch: runtime.GOARCH, ABI: abi}
	if k.Arch != "amd64" {
		return k, fmt.Errorf("unsupported architecture %s", k.Arch)
	}
	var cmd *exec.Cmd
	switch k.Distro {
	case "debian":
		if (k.Release != "12" || osinfo["VERSION_CODENAME"] != "bookworm") && (k.Release != "13" || osinfo["VERSION_CODENAME"] != "trixie") {
			return k, fmt.Errorf("unsupported Debian release")
		}
		cmd = exec.Command("dpkg-query", "-W", "-f=${db:Status-Eflag}.${db:Status-Status} ${Package} ${Architecture} ${Version}", "linux-image-"+abi)
	default:
		return k, fmt.Errorf("unsupported distribution %q", k.Distro)
	}
	data, err := cmd.Output()
	if err != nil {
		return k, fmt.Errorf("official running kernel package lookup: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) != 4 || fields[0] != "ok.installed" || fields[1] != "linux-image-"+abi || fields[2] != "amd64" {
		return k, fmt.Errorf("expected installed Debian linux-image-%s:amd64", abi)
	}
	if !strings.Contains(" "+readTrim(versionPath)+" ", " Debian "+fields[3]+" ") {
		return k, fmt.Errorf("running Debian build differs from installed package %s; boot the matching official kernel", fields[3])
	}
	k.Version = fields[3]
	notes, err := os.ReadFile(filepath.Clean(notesPath))
	if err != nil {
		return k, err
	}
	k.BuildID, err = RunningBuildID(notes)
	if err != nil {
		return k, err
	}
	if k.Track() == "" {
		return k, fmt.Errorf("unsupported default AMD64 kernel: %+v", *k)
	}
	return k, nil
}
