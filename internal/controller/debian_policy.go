// Debian's tracker decides eligibility for each verified source range.
// An unavailable, stale or ambiguous decision never enables publication.
package controller

import (
	"context"
	"net/http"
	"time"

	"kpctl/internal/model"
)

type debianDecision struct {
	Channel string `json:"channel"`
	Reason  string `json:"reason"`
}
type debianPolicy struct {
	Expected  []string                  `json:"expected,omitempty"`
	Tracker   string                    `json:"tracker"`
	Decisions map[string]debianDecision `json:"decisions"`
}

func (s *Server) debianPolicy(ctx context.Context, track, version string, ids []string) (debianPolicy, error) {
	k, ok := model.DistributionTrack(track)
	if !ok || k.Release != "12" || len(ids) > 2048 {
		return debianPolicy{}, fail(http.StatusBadRequest, "invalid Debian policy query")
	}
	if version != "" {
		_, _, ok := model.DebianSourceTags(k.Release, version)
		order, err := debCompare(k.Version, version)
		if !ok || err != nil || order >= 0 {
			return debianPolicy{}, fail(http.StatusBadRequest, "need a newer Debian source")
		}
	}
	feed, err := s.debianCoverage.inventory(ctx, s.cfg.DataDir)
	if err != nil || feed == nil || time.Since(feed.FetchedAt) > 24*time.Hour || feed.FetchedAt.After(time.Now().Add(time.Minute)) {
		return debianPolicy{}, fail(http.StatusServiceUnavailable, "fresh Debian tracker snapshot required")
	}
	return feed.policy(k.Version, version, ids)
}

func (feed *debianInventory) policy(base, target string, ids []string) (debianPolicy, error) {
	result := debianPolicy{Tracker: feed.SHA256, Decisions: map[string]debianDecision{}}
	for _, id := range ids {
		if !cveID.MatchString(id) {
			return result, fail(http.StatusBadRequest, "invalid CVE")
		}
		result.Decisions[id] = debianDecision{model.DebianReview, "missing tracker entry"}
	}
	for _, row := range feed.Series["bookworm"] {
		if _, requested := result.Decisions[row.CVE]; !requested {
			continue
		}
		decision := debianDecision{model.DebianReview, "undetermined"}
		switch {
		case row.Status == "resolved" && row.Fixed == "0":
			decision = debianDecision{model.DebianSkip, "not affected"}
		case row.Status == "resolved" && debVersion.MatchString(row.Fixed):
			order, err := debCompare(row.Fixed, base)
			if err != nil {
				return result, err
			}
			if order <= 0 {
				decision = debianDecision{model.DebianSkip, "fixed on base"}
			} else if target != "" {
				order, err = debCompare(row.Fixed, target)
				if err != nil {
					return result, err
				}
				if order <= 0 {
					decision = debianDecision{model.DebianRelease, row.Fixed}
				} else {
					decision.Reason = "fixed after selected release"
				}
			}
		case row.Status == "open":
			decision = debianDecision{model.DebianPreview, "open"}
		}
		if decision.Channel != model.DebianSkip && (row.Urgency == "unimportant" || row.NoDSA != "" || row.NoDSAReason != "") {
			decision = debianDecision{model.DebianTrial, "unimportant / no-dsa"}
		}
		result.Decisions[row.CVE] = decision
	}
	return result, nil
}

// Builders query a batch, then submit one fix. Recheck the complete group
// before taking the store lock, including the exact snapshot used in trials.
func (s *Server) checkDebianPolicy(ctx context.Context, track string, patch model.DiscoveredPatch, preview bool) error {
	c := patch.Debian
	if !c.Valid(preview) {
		return fail(http.StatusBadRequest, "invalid Debian commit proof")
	}
	version := ""
	if patch.FixedRelease != nil {
		version = patch.FixedRelease.Version
	}
	policy, err := s.debianPolicy(ctx, track, version, patch.CVEs)
	if err != nil {
		return err
	}
	if c.Tracker != policy.Tracker {
		return fail(http.StatusConflict, "Debian tracker changed during trial")
	}
	channel := model.DebianSkip
	for _, row := range policy.Decisions {
		switch row.Channel {
		case model.DebianPreview:
			channel = model.DebianPreview
		case model.DebianRelease:
			if channel == model.DebianSkip {
				channel = model.DebianRelease
			}
		case model.DebianSkip:
		default:
			return fail(http.StatusConflict, "Debian candidate restricted: %s", row.Reason)
		}
	}
	if channel != c.Channel {
		return fail(http.StatusConflict, "wrong Debian channel")
	}
	return nil
}

func (s *Server) handleDebianPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version string   `json:"version"`
		CVEs    []string `json:"cves"`
	}
	if !decodeRequest(w, r, &req) {
		return
	}
	track := r.PathValue("kernel")
	result, err := s.debianPolicy(r.Context(), track, req.Version, req.CVEs)
	if err != nil {
		writeErr(w, err)
		return
	}
	if req.Version != "" {
		k, _ := model.DistributionTrack(track)
		feed, err := s.debianCoverage.inventory(r.Context(), s.cfg.DataDir)
		if err != nil || feed == nil || feed.SHA256 != result.Tracker {
			writeErr(w, fail(http.StatusConflict, "tracker changed"))
			return
		}
		base, err := feed.fixedAtVersion("bookworm", k.Version)
		if err != nil {
			writeErr(w, err)
			return
		}
		target, err := feed.fixedAtVersion("bookworm", req.Version)
		if err != nil {
			writeErr(w, err)
			return
		}
		for _, row := range feed.Series["bookworm"] {
			if row.Status == "resolved" && target[row.Fixed] && !base[row.Fixed] {
				result.Expected = append(result.Expected, row.CVE)
			}
		}
	}
	writeJSON(w, http.StatusOK, result)
}
