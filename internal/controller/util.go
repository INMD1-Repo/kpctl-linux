// 이 파일: 컨트롤러의 HTTP 응답, 입력 검증, 해시와 외부 명령 실행을 지원합니다.
package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/model"
)

// ── HTTP 오류 ──

// httpError 는 "이 오류는 HTTP 몇 번으로 돌려줘라"는 뜻의 오류입니다.
// Update 함수 안에서 fail(...) 을 돌려주면 해당 상태 코드로 응답됩니다.
type httpError struct {
	code int
	msg  string
}

// Error는 응답과 감사 기록에 사용할 오류 문구를 보존합니다.
func (e *httpError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &httpError{code: code, msg: fmt.Sprintf(format, args...)}
}

// ── JSON 도우미 ──

const maxBody = 64 << 20 // 64MB (빌드 결과 모듈이 base64 로 들어오므로 넉넉하게)

// maxSmallBody 는 미인증으로 도달하는 등록 같은 작은 요청의 본문 상한입니다.
const maxSmallBody = 64 << 10 // 64KB

func readJSON(r *http.Request, v any) error {
	return readJSONLimit(r, v, maxBody)
}

// readOptionalJSON은 본문 길이가 명시적으로 0인 요청에만 기본값을 유지합니다.
func readOptionalJSON(r *http.Request, v any) error {
	if r.ContentLength == 0 {
		return nil
	}
	return readJSON(r, v)
}

// requestJobID는 빌드 결과와 승인·로그 API에서 같은 작업 번호 형식을 사용하게 합니다.
func requestJobID(r *http.Request) (int, error) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		return 0, fail(http.StatusBadRequest, "작업 번호가 잘못됐습니다")
	}
	return id, nil
}

func writeOK(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]string{"result": "ok"})
}

func readJSONLimit(r *http.Request, v any, limit int64) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, limit))
	if err := dec.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "요청 JSON 해석 실패: %v", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRaw(w http.ResponseWriter, code int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// writeErr 는 오류를 {"error": "..."} 형태로 돌려줍니다.
func writeErr(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		writeJSON(w, he.code, map[string]string{"error": he.msg})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// ── 이름 검사 (경로 조작 방지) ──

var (
	kernelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	moduleRe = regexp.MustCompile(`^[a-z0-9_]{1,55}$`)
	cveRe    = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
)

func validKernel(k string) bool {
	if strings.HasPrefix(k, "native__") {
		_, ok := model.DistributionTrack(k)
		return ok
	}
	return kernelRe.MatchString(k) && !strings.Contains(k, "..")
}
func validModule(m string) bool { return moduleRe.MatchString(m) }

// normalizeCVEs 는 CVE 목록을 대문자로 맞추고 중복을 없앱니다.
func normalizeCVEs(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range in {
		for _, m := range cveRe.FindAllString(c, -1) {
			m = strings.ToUpper(m)
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

// maxHostnameLen 은 DNS 전체 이름 최대 길이(RFC 1035)입니다.
const maxHostnameLen = 253

// validHostname 은 등록 호스트명이 안전한 문자만 쓰는지 봅니다. 영문·숫자·'.'·'-'·'_'
// 만 허용하고, 첫 글자는 '-'(명령 옵션 오인)나 '.' 일 수 없습니다. 공백·개행·제어문자와
// 비ASCII 는 모두 거부되어 audit.log 줄 주입이 막힙니다.
func validHostname(h string) bool {
	if h == "" || len(h) > maxHostnameLen || h[0] == '-' || h[0] == '.' {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// looksLikePatch 는 내용이 diff 형식처럼 보이는지 간단히 확인합니다.
func looksLikePatch(s string) bool {
	return strings.Contains(s, "--- ") && strings.Contains(s, "+++ ") && strings.Contains(s, "@@")
}

// ── 토큰 ──

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// sameSecret 은 시간 차이로 토큰이 새지 않도록 비교합니다.
func sameSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ── 외부 명령 실행 ──

// runCommand 는 설정 파일에 적힌 명령을 실행합니다.
// 인자 안의 "{이름}" 은 vars 값으로 바뀝니다. 예: {"host": "server-01"} → "{host}" 가 "server-01" 로.
// 셸을 거치지 않으므로 호스트 이름에 특수문자가 있어도 안전합니다.
func runCommand(tmpl []string, vars map[string]string, timeout time.Duration) (string, error) {
	if len(tmpl) == 0 {
		return "", errors.New("명령이 비어 있습니다")
	}
	args := make([]string, len(tmpl))
	for i, a := range tmpl {
		for k, v := range vars {
			a = strings.ReplaceAll(a, "{"+k+"}", v)
		}
		args[i] = a
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s 실행 실패: %w", args[0], err)
	}
	return string(out), nil
}
