// 이 파일: 공개된 수정 커밋의 아카이브를 검증하고 Ubuntu 커밋 메시지와 연결합니다.
package builder

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

const cveFeedMappingLimit = 1_000_000

var cveFeedPath = regexp.MustCompile(`^cve/published/([0-9]{4})/(CVE-([0-9]{4})-[0-9]{4,})\.(sha1|dyad)$`)

// schema와 실제 clone(84a53c896276bc79eb2c0b9864fc2a53afe270b8)을 기준으로 합니다.
// .sha1은 fixing commits, .dyad는 vulnerable-version:introduced:fixed-version:fixed입니다.
// https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/cve/schema
func parseCVEFeedArchive(input io.Reader) (cveFeedIndex, error) {
	counted := &cveFeedReader{input: input, left: cveFeedArchiveLimit}
	archive := tar.NewReader(counted)
	index := cveFeedIndex{}
	seen := map[string]bool{}
	shaFiles, entries := 0, 0
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("CVE feed archive 형식/크기 검토 필요: %w", err)
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if !strings.HasPrefix(header.Name, "cve/published/") || (!strings.HasSuffix(header.Name, ".sha1") && !strings.HasSuffix(header.Name, ".dyad")) {
			continue
		}
		match := cveFeedPath.FindStringSubmatch(header.Name)
		if match == nil || match[1] != match[3] {
			return nil, fmt.Errorf("CVE feed 공개 수정 기록의 경로/연도가 잘못됐습니다")
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("CVE feed 공개 수정 기록에 symlink 또는 비정규 파일이 있습니다")
		}
		if header.Size < 1 || header.Size > cveFeedFileLimit {
			return nil, fmt.Errorf("CVE feed 공개 수정 기록의 크기가 잘못됐습니다")
		}
		if seen[header.Name] {
			return nil, fmt.Errorf("CVE feed 공개 수정 기록이 중복됐습니다")
		}
		seen[header.Name] = true
		data, err := io.ReadAll(archive)
		if err != nil {
			return nil, fmt.Errorf("CVE feed 공개 수정 기록 읽기 실패: %w", err)
		}
		cve := match[2]
		shaFile := match[4] == "sha1"
		if shaFile {
			shaFiles++
		}
		fixes, err := cveFixCommits(cve, data, shaFile)
		if err != nil {
			return nil, err
		}
		for _, sha := range fixes {
			duplicate := false
			for _, id := range index[sha] {
				duplicate = duplicate || id == cve
			}
			if !duplicate {
				index[sha] = append(index[sha], cve)
				entries++
			}
			if entries > cveFeedMappingLimit {
				return nil, fmt.Errorf("CVE feed 수정 매핑 수 한도 초과")
			}
		}
	}
	if shaFiles == 0 || len(index) == 0 {
		return nil, fmt.Errorf("CVE feed에 유효한 공개 수정 매핑이 없습니다")
	}
	for sha := range index {
		sort.Strings(index[sha])
	}
	return index, nil
}

// 공개 기록에서 형식을 검증하고 수정 커밋 ID만 꺼냅니다.
func cveFixCommits(cve string, data []byte, shaFile bool) ([]string, error) {
	var fixes []string
	if shaFile {
		fixes = strings.Fields(string(data))
		if len(fixes) == 0 {
			return nil, fmt.Errorf("CVE feed 공개 .sha1이 비어 있습니다: %s", cve)
		}
		for _, sha := range fixes {
			if !fullCommit.MatchString(sha) {
				return nil, fmt.Errorf("CVE feed 공개 .sha1의 수정 ID 형식 오류: %s", cve)
			}
		}
		return fixes, nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 4 || fields[0] == "" || fields[2] == "" || (fields[1] != "0" && !fullCommit.MatchString(fields[1])) {
			return nil, fmt.Errorf("CVE feed 공개 .dyad 행 형식 오류: %s", cve)
		}
		// 실제 저장소의 0:0은 아직 수정이 없다는 sentinel이며 취약점 도입 ID가 아닙니다.
		if fields[2] == "0" && fields[3] == "0" {
			continue
		}
		if fields[2] == "0" || !fullCommit.MatchString(fields[3]) {
			return nil, fmt.Errorf("CVE feed 공개 .dyad 수정 ID 형식 오류: %s", cve)
		}
		fixes = append(fixes, fields[3])
	}
	return fixes, nil
}

type cveFeedReader struct {
	input io.Reader
	left  int64
}

// Read는 아카이브 전체에 적용되는 읽기 한도를 지킵니다.
func (r *cveFeedReader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, fmt.Errorf("CVE feed archive 크기 한도 초과")
	}
	if int64(len(p)) > r.left {
		p = p[:r.left]
	}
	n, err := r.input.Read(p)
	r.left -= int64(n)
	return n, err
}

// Git -x의 '(cherry picked from commit ...)' 및 커널 stable/Ubuntu의 명시 trailer만 읽습니다.
// Fixes:와 본문에 인용한 ID는 취약점 도입 커밋일 수 있어 추출하지 않습니다.
var upstreamCVECommits = regexp.MustCompile(`(?im)^(?:\((?:cherry picked|backported) from commit ([0-9a-f]{40})\)|\[\s*Upstream commit ([0-9a-f]{40})\s*\]|commit ([0-9a-f]{40}) upstream\.?)\s*$`)

func mappedCVEs(message string, index cveFeedIndex) []string {
	return mappedFixCVEs("", message, index)
}

// A stable commit can itself be the fixing ID in a published dyad.
func mappedFixCVEs(sha, message string, index cveFeedIndex) []string {
	ids := map[string]bool{}
	for _, id := range index[sha] {
		ids[id] = true
	}
	for _, id := range extractCVEs(message) {
		ids[id] = true
	}
	for _, match := range upstreamCVECommits.FindAllStringSubmatch(message, -1) {
		for _, sha := range match[1:] {
			for _, id := range index[strings.ToLower(sha)] {
				ids[id] = true
			}
		}
	}
	var out []string
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
