// Debian's context search follows the original lines of the failing hunks.
// An unrelated edit elsewhere in a large file is never a dependency by path alone.
package builder

import (
	"fmt"
	"regexp"
	"strings"
)

var oldHunk = regexp.MustCompile(`(?m)^@@ -([0-9]+)(?:,([0-9]+))? [+]`)

func (s *prerequisiteSearch) addHunkAuthors(dir, base string) (bool, error) {
	failed, files, detail, err := applyCheck(dir, base, s.ordered())
	if err != nil || failed == "" {
		return false, err
	}
	changed := false
	for _, file := range files {
		diff, err := git(dir, "diff", "--no-renames", failed+"^", failed, "--", file)
		if err != nil {
			return false, err
		}
		args := []string{"blame", "--porcelain"}
		for _, m := range oldHunk.FindAllStringSubmatch(diff, -1) {
			if m[1] == "0" || m[2] == "0" {
				continue
			}
			n := m[2]
			if n == "" {
				n = "1"
			}
			args = append(args, "-L", m[1]+",+"+n)
		}
		if len(args) == 2 {
			continue
		}
		// Restrict blame to this range. Boundary commits are excluded by positions.
		out, err := git(dir, append(args, base+".."+failed+"^", "--", file)...)
		if err != nil {
			return false, err
		}
		for _, row := range strings.Split(out, "\n") {
			id, _, _ := strings.Cut(row, " ")
			if fullCommit.MatchString(id) && s.add(id, "context: "+file) {
				changed = true
			}
		}
	}
	if !changed {
		return false, &unresolvedError{fmt.Sprintf("cannot resolve %s: %s", shortSHA(failed), detail)}
	}
	return true, nil
}

func (r debianRange) resolve(plan *divergedPlan, sha string, positions map[string]int) (*patchSet, error) {
	search := prerequisiteSearch{positions: positions, included: map[string]bool{sha: true}, checked: map[string]bool{}, present: plan.alreadyPresent, symbols: map[string]bool{}}
	// Only provisional context commits can be removed. Keep symbol dependencies
	// even when the unified diff happens to apply without a declaration.
	context := map[string]bool{}
	for {
		changed, err := search.addSymbolDependencies(r.Repo, r.Base, r.Latest)
		if err != nil {
			return nil, err
		}
		if !changed {
			changed, err = search.addHunkAuthors(r.Repo, r.Base)
			if err != nil {
				return nil, err
			}
			for id := range search.included {
				if !search.checked[id] {
					context[id] = true
				}
			}
			if !changed {
				break
			}
		}
		if len(search.included) > 1+maxPrereqDefault {
			return nil, &unresolvedError{"too many prerequisite commits"}
		}
	}
	for _, id := range search.ordered() {
		if !context[id] || search.symbols[id] {
			continue
		}
		delete(search.included, id)
		failed, _, _, err := applyCheck(r.Repo, r.Base, search.ordered())
		if err != nil {
			return nil, err
		}
		if failed != "" {
			search.included[id] = true
		}
	}
	return &patchSet{Commits: search.ordered()}, nil
}
