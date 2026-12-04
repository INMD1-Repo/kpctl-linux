// 이 파일: 미서명 원본의 해시를 고정하고 모듈 서명과 사본 파일 저장을 수행합니다.
package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"kpctl/internal/model"
)

func (s *Server) signingArtifactFile(kernel, module, key string) string {
	if key == "" {
		return s.artifactFile(kernel, module)
	}
	return filepath.Join(filepath.Dir(s.artifactFile(kernel, module)), "signed-"+key, module+".ko")
}

func (s *Server) unsignedArtifactFile(kernel, module string) string {
	return filepath.Join(filepath.Dir(s.artifactFile(kernel, module)), ".unsigned-"+module+".ko")
}

// redactSigningOutput은 서명 도구의 오류 출력에서 sign_command 인자(개인키·인증서 경로 등)를 가립니다.
// 오류는 API 응답·감사 로그에 실리므로 도구가 되돌려 준 키 경로가 그대로 노출되지 않게 합니다.
// 실행 파일 이름(첫 인자)과 치환 자리표시자는 비밀이 아니므로 그대로 둡니다.
func redactSigningOutput(out string, command []string) string {
	if strings.Contains(out, "PRIVATE KEY-----") {
		return "<redacted>"
	}
	for i, arg := range command {
		if i == 0 || arg == "" || strings.Contains(arg, "{") {
			continue
		}
		out = strings.ReplaceAll(out, arg, "<redacted>")
	}
	return out
}

func signingBytesSHA256(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func signModule(key SigningKey, kernel, path, unsignedSum string, certDER []byte) (string, error) {
	abi := kernel
	if k, ok := model.DistributionTrack(kernel); ok {
		abi = k.ABI
	}
	out, err := runCommand(key.SignCommand, map[string]string{"module": path, "kernel": abi, "track": kernel}, 5*time.Minute)
	if err != nil {
		if filepath.Base(key.SignCommand[0]) == "sign-file" && (errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrPermission)) {
			return "", fail(http.StatusInternalServerError, "키 %s: 컨트롤러의 linux-headers-%s 및 서비스 계정의 sign-file 실행 권한 확인: %v", key.ID, kernel, err)
		}
		return "", fail(http.StatusInternalServerError, "모듈 서명 실패 (키 %s): %v\n%s", key.ID, err, redactSigningOutput(out, key.SignCommand))
	}
	sum, err := verifyModuleSignature(path, unsignedSum, certDER)
	if err != nil {
		return "", fail(http.StatusInternalServerError, "모듈 서명 검증 실패 (키 %s): %v", key.ID, err)
	}
	return sum, nil
}

// writeSigningBytes는 서명 전 원본·variant를 임시 파일에서 원자적으로 게시합니다.
func writeSigningBytes(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".signing-bytes-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o640); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// pinnedUnsignedArtifact는 built 작업만 최초 pin을 허용합니다. 기존 released 작업의
// pin이 없다고 현재 서명 파일에서 원본을 추정하여 키 교체에 사용하지 않습니다.
func (s *Server) pinnedUnsignedArtifact(id int, kernel, module string) ([]byte, error) {
	var pinned string
	var checkErr error
	s.store.View(func(st *State) {
		job := st.job(id)
		if job == nil || job.Status != model.JobBuilt || job.Kernel != kernel || job.ModuleName != module {
			checkErr = fail(http.StatusConflict, "서명 전 원본을 고정할 built 작업 상태가 바뀌었습니다")
			return
		}
		pinned = job.UnsignedSHA256
	})
	if checkErr != nil {
		return nil, checkErr
	}
	original := s.unsignedArtifactFile(kernel, module)
	data, err := os.ReadFile(original)
	if os.IsNotExist(err) {
		data, err = os.ReadFile(s.artifactFile(kernel, module))
		if err == nil && pinned != "" && signingBytesSHA256(data) != pinned {
			return nil, fmt.Errorf("업로드한 서명 전 원본 SHA256이 일치하지 않습니다")
		}
		if err == nil {
			err = writeSigningBytes(original, data)
		}
	} else if err == nil && pinned == "" {
		// 이전 built 상태의 첫 승인만 허용하되, 보존본과 현재 raw 파일이 다르면
		// 어느 쪽도 신뢰할 근거가 없으므로 임의로 하나를 선택하지 않습니다.
		raw, rawErr := os.ReadFile(s.artifactFile(kernel, module))
		if rawErr != nil || signingBytesSHA256(raw) != signingBytesSHA256(data) {
			return nil, fmt.Errorf("기존 built 원본을 고정할 수 없습니다: raw 파일과 보존본이 다릅니다")
		}
	}
	if err != nil {
		return nil, err
	}
	checksum := signingBytesSHA256(data)
	if pinned != "" && pinned != checksum {
		return nil, fmt.Errorf("보존된 서명 전 원본 SHA256이 바뀌었습니다")
	}
	if err := s.store.Update(func(st *State) error {
		job := st.job(id)
		if job == nil || job.Status != model.JobBuilt || job.Kernel != kernel || job.ModuleName != module {
			return fail(http.StatusConflict, "서명 전 원본 pin 중 작업 상태가 바뀌었습니다")
		}
		if job.UnsignedSHA256 != "" && job.UnsignedSHA256 != checksum {
			return fmt.Errorf("서명 전 원본 pin이 현재 바이트와 다릅니다")
		}
		actual, err := fileSHA256(original)
		if err != nil || actual != checksum {
			return fmt.Errorf("서명 전 원본이 pin 기록 중 바뀌었습니다")
		}
		job.UnsignedSHA256 = checksum
		return nil
	}); err != nil {
		return nil, err
	}
	return data, nil
}
