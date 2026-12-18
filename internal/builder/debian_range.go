// Debian candidate selection shares the CNA index and equivalent-commit
// checks with Ubuntu. The caller has already verified the package trees.
package builder

import (
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"kpctl/internal/model"
)

type debianRange struct {
	Distro string `json:"distro"`
	Repo   string `json:"repo"`
	Base   string `json:"base"`
	Latest string `json:"latest"`
	Cache  string `json:"cache"`
	Feed   string `json:"feed"`
}

type debianCandidate struct {
	Fix      string   `json:"fix"`
	Mainline string   `json:"mainline,omitempty"`
	Title    string   `json:"title"`
	CVEs     []string `json:"cves"`
	Commits  []string `json:"commits,omitempty"`
	Review   string   `json:"review,omitempty"`
}

type debianSelection struct {
	Feed       string            `json:"feed"`
	Scanned    int               `json:"scanned"`
	Present    int               `json:"present"`
	Candidates []debianCandidate `json:"candidates"`
}

// PlanDebianRange is a local, non-publishing bridge to the native driver.
func PlanDebianRange(input io.Reader, output io.Writer) error {
	var r debianRange
	if err := json.NewDecoder(input).Decode(&r); err != nil {
		return err
	}
	if r.Distro != "debian" || !filepath.IsAbs(r.Repo) || !filepath.IsAbs(r.Cache) {
		return fmt.Errorf("invalid Debian range")
	}
	base, ok := model.NativeTagVersion("debian", "12", strings.TrimPrefix(r.Base, "refs/tags/kpctl/"))
	if !ok || !strings.HasPrefix(r.Base, "refs/tags/kpctl/") {
		return fmt.Errorf("invalid Debian base")
	}
	if !fullCommit.MatchString(r.Latest) {
		latest, ok := model.NativeTagVersion("debian", "12", strings.TrimPrefix(r.Latest, "refs/tags/kpctl/"))
		if !ok || !strings.HasPrefix(r.Latest, "refs/tags/kpctl/") || exec.Command("dpkg", "--compare-versions", base, "lt", latest).Run() != nil {
			return fmt.Errorf("invalid or reversed Debian release")
		}
	}
	b := Builder{cfg: &Config{WorkDir: r.Cache, CVEFeed: &CVEFeedConfig{Enabled: true, URL: r.Feed}}}
	index, err := b.loadCVEFeed()
	if err != nil {
		return err
	}
	selected, err := r.selectFixes(index)
	if err != nil {
		return err
	}
	selected.Feed = b.cveFeedSnapshot.commit
	return json.NewEncoder(output).Encode(selected)
}

func upstreamID(message string) string {
	var id string
	for _, m := range upstreamCVECommits.FindAllStringSubmatch(message, -1) {
		sha := strings.ToLower(strings.Join(m[1:], ""))
		if id != "" && id != sha {
			return ""
		}
		id = sha
	}
	return id
}

func (r debianRange) selectFixes(index cveFeedIndex) (*debianSelection, error) {
	plan, err := compareBranches(r.Repo, r.Base, r.Latest)
	if err != nil {
		return nil, err
	}
	// No path filter here: headers, drivers and mixed changes must all be classified.
	log, err := git(r.Repo, "log", "--reverse", "--topo-order", "--no-merges", "-z", "--format=%H%x00%B", r.Base+".."+r.Latest)
	if err != nil {
		return nil, err
	}
	out := &debianSelection{Candidates: []debianCandidate{}}
	fields := strings.Split(strings.TrimSuffix(log, "\x00"), "\x00")
	if len(fields)%2 != 0 {
		return nil, fmt.Errorf("invalid git log")
	}
	positions := map[string]int{}
	messages := map[string]string{}
	for i := 0; i < len(fields); i += 2 {
		positions[fields[i]] = i / 2
		messages[fields[i]] = fields[i+1]
	}
	for i := 0; i < len(fields); i += 2 {
		sha, msg := fields[i], fields[i+1]
		out.Scanned++
		ids := mappedFixCVEs(sha, msg, index)
		if len(ids) == 0 {
			continue
		}
		c := debianCandidate{Fix: sha, Mainline: upstreamID(msg), Title: firstLineOf(msg), CVEs: ids}
		basePresence, err := presenceInTree(r.Repo, r.Base, sha)
		if err != nil {
			return nil, err
		}
		plan.presence[sha] = basePresence
		if basePresence == presencePresent {
			out.Present++
			continue
		}
		targetPresence, err := presenceInTree(r.Repo, r.Latest, sha)
		if err != nil {
			return nil, err
		}
		switch {
		case isRevertCommit(msg):
			c.Review = "revert"
		case targetPresence != presencePresent:
			c.Review = "fix not confirmed in final tree"
		case plan.equivalent[sha] && basePresence == presenceUnknown:
			c.Review = "ambiguous backport on base"
		default:
			ps, err := r.resolve(plan, sha, positions)
			if err != nil {
				c.Review = err.Error()
			} else if err = validatePatchSet(r.Repo, ps, nil); err != nil {
				c.Review = err.Error()
			} else {
				c.Commits = ps.Commits
				// Include the security policy of every linked dependency.
				for _, id := range ps.Commits {
					if id != sha {
						c.CVEs = append(c.CVEs, mappedFixCVEs(id, messages[id], index)...)
					}
				}
				slices.Sort(c.CVEs)
				c.CVEs = slices.Compact(c.CVEs)
			}
		}
		out.Candidates = append(out.Candidates, c)
	}
	return out, nil
}
