// 이 파일: Debian 커밋 수집에 사용하는 태그와 수정 근거 및 적용 순서를 정의합니다.
package model

import (
	"regexp"
	"strings"
)

// DebianSourceTags returns both independent names. Several uploads can share
// one stable tag. Never infer the Debian revision from the stable tag.
func DebianSourceTags(release, version string) (packaging, stable string, ok bool) {
	p, ok := debianProfile("debian", release)
	if !ok || !p.version.MatchString(version) {
		return "", "", false
	}
	upstream, _, _ := strings.Cut(version, "-")
	return "debian/" + strings.ReplaceAll(version, "~", "_"), "v" + upstream, true
}

const (
	DebianRelease = "release"
	DebianPreview = "prerelease"
	DebianTrial   = "trial"
	DebianReview  = "review"
	DebianSkip    = "skip"
)

// DebianUnit은 Git 원본 diff의 해시를 적용 순서대로 고정합니다.
type DebianUnit struct {
	SHA    string `json:"sha"`
	SHA256 string `json:"sha256"`
}

// DebianCommit is separate from Patch.Commit, which still identifies the
// signed packaging revision. Parents omit paths with no previous delta.
type DebianCommit struct {
	Fix          string            `json:"fix"`
	Mainline     string            `json:"mainline,omitempty"`
	Units        []DebianUnit      `json:"units"`
	Parents      map[string]string `json:"parents,omitempty"`
	Required     []string          `json:"required,omitempty"`
	BaseTree     string            `json:"base_tree"`
	TargetTree   string            `json:"target_tree"`
	StableTag    string            `json:"stable_tag"`
	StableSHA    string            `json:"stable_sha"`
	StableSigner string            `json:"stable_signer"`
	Feed         string            `json:"feed"`
	Tracker      string            `json:"tracker"`
	Channel      string            `json:"channel"`
}

var stableSigner = regexp.MustCompile("^[A-F0-9]{40}$")
var stableBookworm = regexp.MustCompile(`^v6\.1\.[0-9]+$`)

func (c *DebianCommit) Valid(preview bool) bool {
	if c == nil || len(c.Units) == 0 || len(c.Units) > 13 || len(c.Required) > 12 ||
		!buildID.MatchString(c.BaseTree) || !buildID.MatchString(c.TargetTree) ||
		!buildID.MatchString(c.StableSHA) || !stableBookworm.MatchString(c.StableTag) ||
		!stableSigner.MatchString(c.StableSigner) || !buildID.MatchString(c.Feed) ||
		!sha256Hex.MatchString(c.Tracker) || c.Mainline != "" && !buildID.MatchString(c.Mainline) ||
		!(preview && c.Channel == DebianPreview || !preview && c.Channel == DebianRelease) {
		return false
	}
	seen := map[string]bool{}
	for _, u := range c.Units {
		if !buildID.MatchString(u.SHA) || !sha256Hex.MatchString(u.SHA256) || seen[u.SHA] {
			return false
		}
		seen[u.SHA] = true
	}
	return seen[c.Fix]
}
