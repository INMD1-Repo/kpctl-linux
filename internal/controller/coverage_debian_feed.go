// 이 파일: Debian Security Tracker JSON에서 지원 릴리스의 linux CVE만 추출합니다.
package controller

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

const debianTracker = "https://security-tracker.debian.org/tracker/"
const debianFeedURL = debianTracker + "data/json"
const debianFeedLimit = 256 << 20

var debianCoverageSeries = map[string]string{"12": "bookworm", "13": "trixie"}

type debianRelease struct {
	Status      string `json:"status"`
	Fixed       string `json:"fixed_version,omitempty"`
	Urgency     string `json:"urgency,omitempty"`
	NoDSA       string `json:"nodsa,omitempty"`
	NoDSAReason string `json:"nodsa_reason,omitempty"`
}

type debianRecord struct {
	CVE string `json:"cve"`
	debianRelease
}

type debianInventory struct {
	Schema    int                       `json:"schema_version"`
	Source    string                    `json:"source_url"`
	SHA256    string                    `json:"source_sha256"`
	FetchedAt time.Time                 `json:"fetched_at"`
	Series    map[string][]debianRecord `json:"series"`

	mu    sync.Mutex
	bases map[string]map[string]bool // 릴리스·기준 버전별 fixed_version 비교 결과
}

func expectDelimiter(dec *json.Decoder, want json.Delim) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token != want {
		return fmt.Errorf("트래커 JSON 구분자 %q 필요", want)
	}
	return nil
}

func importDebianInventory(input io.Reader) (*debianInventory, error) {
	limited := &io.LimitedReader{R: input, N: debianFeedLimit + 1}
	digest := sha256.New()
	dec := json.NewDecoder(io.TeeReader(limited, digest))
	if err := expectDelimiter(dec, '{'); err != nil {
		return nil, err
	}
	feed := &debianInventory{Schema: 1, Source: debianFeedURL, Series: make(map[string][]debianRecord)}
	for dec.More() {
		pkg, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if pkg == "linux" {
			err = feed.readLinux(dec)
		} else {
			err = dec.Decode(&struct{}{})
		}
		if err != nil {
			return nil, err
		}
	}
	if err := expectDelimiter(dec, '}'); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF || limited.N == 0 {
		return nil, fmt.Errorf("트래커 JSON 크기 또는 끝이 잘못되었습니다")
	}
	feed.SHA256 = fmt.Sprintf("%x", digest.Sum(nil))
	feed.FetchedAt = time.Now().UTC()
	if err := feed.prepare(); err != nil {
		return nil, err
	}
	return feed, nil
}

func (feed *debianInventory) readLinux(dec *json.Decoder) error {
	if err := expectDelimiter(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		id, _ := token.(string)
		var record struct {
			Releases map[string]debianRelease `json:"releases"`
		}
		if err := dec.Decode(&record); err != nil {
			return err
		}
		if cveID.MatchString(id) {
			for _, series := range debianCoverageSeries {
				if rel, ok := record.Releases[series]; ok {
					feed.Series[series] = append(feed.Series[series], debianRecord{id, rel})
				}
			}
		}
	}
	return expectDelimiter(dec, '}')
}

// 압축 캐시와 새로 수신한 자료에 같은 검사를 적용하고 페이지 순서를 한 번만 정합니다.
func (feed *debianInventory) prepare() error {
	if feed.Schema != 1 || feed.Source != debianFeedURL || !sha256Hex.MatchString(feed.SHA256) || feed.FetchedAt.IsZero() {
		return fmt.Errorf("Debian CVE 목록의 출처 정보가 잘못되었습니다")
	}
	for _, series := range debianCoverageSeries {
		rows := feed.Series[series]
		if len(rows) == 0 {
			return fmt.Errorf("%s linux CVE 목록이 비었습니다", series)
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].CVE > rows[j].CVE })
		for i, row := range rows {
			if !cveID.MatchString(row.CVE) || i > 0 && rows[i-1].CVE == row.CVE {
				return fmt.Errorf("%s CVE 식별자가 잘못되었거나 중복됩니다", series)
			}
		}
	}
	feed.bases = make(map[string]map[string]bool)
	return nil
}
