// 이 파일: 배포판 커널의 후보 검토, 서명 증거와 배포 과정을 시험합니다.
package controller

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kpctl/internal/klpcheck"
	"kpctl/internal/klpcheck/klptest"
	"kpctl/internal/model"
)

func installFixedReceipt(t *testing.T, dir, track string, fixed *model.FixedRelease) {
	t.Helper()
	path := filepath.Join(dir, track)
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(fixed)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(path, fixed.Revision+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func installCandidateReceipt(t *testing.T, dir string, base model.DistributionProof, fixed model.FixedRelease, content []byte, parent string) {
	t.Helper()
	paths, err := candidatePaths(content)
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(content))
	pin := model.DistributionCandidateProof{Base: base, Fixed: fixed, Paths: paths, SHA256: sum, CandidateID: fixed.Revision + "/" + sum, Parent: parent}
	data, _ := json.Marshal(pin)
	folder := filepath.Join(dir, base.Track, fixed.Revision)
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, sum+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDistributionReleaseFlow(t *testing.T) {
	key := testSigningKey(t, "fleet", true)
	for _, tc := range []struct{ d, r, abi, v, fpr string }{
		{"debian", "12", "6.1.0-57-amd64", "6.1.192-3", "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"},
		{"debian", "13", "6.12.118+deb13-amd64", "6.12.118-1", "5E04A1E3223A19A20706E20F9904613D4CCE68C6"},
	} {
		t.Run(tc.d+tc.r, func(t *testing.T) {
			s := newAutoServer(t, AutoRollout{})
			s.cfg.Signing = &SigningConfig{Mode: "always", Keys: []SigningKey{key}}
			identity := model.DistributionKernel{Distro: tc.d, Release: tc.r, Arch: "amd64", ABI: tc.abi, Version: tc.v, BuildID: strings.Repeat("1", 40)}
			track := identity.Track()
			host := signingHost(map[string]string{"fleet": "enrolled"})
			host.TokenHash = hashToken("native-token")
			host.Status.Kernel = tc.abi
			host.Status.Distribution = &identity
			if err := s.store.Update(func(st *State) error { st.Hosts[host.ID] = host; return nil }); err != nil {
				t.Fatal(err)
			}
			post := func(path string, v any, status int) string {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return callBuilderAPI(t, s, "POST", path, string(b), status)
			}
			post("/api/builder/kernels/"+track+"/upstream", model.UpstreamReport{LatestTag: "Ubuntu-6.8.0-90.90"}, 400)
			fixed := &model.FixedRelease{ABI: tc.abi, Version: tc.v + "+deb" + tc.r + "u1", Revision: strings.Repeat("a", 40), SourceSHA256: strings.Repeat("2", 64), PackageSHA256: strings.Repeat("3", 64), Signer: tc.fpr}
			if tc.r == "13" {
				post("/api/builder/kernels/"+track+"/discovered", model.DiscoveredRequest{}, 409)
				if got := post("/api/builder/next", model.NextJobRequest{NativeTrack: track, Builder: "trixie"}, 409); !strings.Contains(got, "trixie-security") {
					t.Fatal("blocked builder did not receive remediation", got)
				}
				req := httptest.NewRequest("GET", "/api/status", nil)
				req.Header.Set("Authorization", "Bearer "+testAdmin)
				rec := httptest.NewRecorder()
				s.Handler().ServeHTTP(rec, req)
				if rec.Code != 200 || !strings.Contains(rec.Body.String(), "blocked_unsupported") || !strings.Contains(rec.Body.String(), "trixie-security") {
					t.Fatal("missing inventory-only status", rec.Code)
				}
				for _, target := range []string{track, tc.abi} {
					req = httptest.NewRequest("GET", "/artifacts/"+target+"/test.ko", nil)
					req.Header.Set("Authorization", "Bearer "+testAdmin)
					rec = httptest.NewRecorder()
					s.Handler().ServeHTTP(rec, req)
					if rec.Code != 409 {
						t.Fatal("stock trixie artifact endpoint not blocked", target, rec.Code)
					}
				}

				s.store.View(func(st *State) {
					if !s.desired(st, host).Blocked || s.rolloutEligibility(host, nil).Status != "blocked_unsupported" {
						t.Fatal("trixie management enabled")
					}
				})
				return
			}
			post("/api/builder/kernels/"+track+"/discovered", model.DiscoveredRequest{ExpectedActive: []string{}, Patches: []model.DiscoveredPatch{{FixedRelease: fixed, Commit: strings.Repeat("a", 40), Title: "fixture", Content: "diff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-x\n+y\n"}}}, 200)
			post("/api/builder/next", model.NextJobRequest{Builder: "legacy"}, 204)
			wrong := identity
			wrong.BuildID = strings.Repeat("2", 40)
			post("/api/builder/next", model.NextJobRequest{Builder: "other", NativeTrack: wrong.Track()}, 204)
			var task model.BuildTask
			if err := json.Unmarshal([]byte(post("/api/builder/next", model.NextJobRequest{Builder: "native", NativeTrack: track}, 200)), &task); err != nil {
				t.Fatal(err)
			}
			if task.Job.Kernel != track || len(task.Patches) != 1 || task.Patches[0].Validate() != nil {
				t.Fatal(task)
			}
			name := model.NativeModuleName(track, 1)
			proof := model.DistributionProof{Track: track, SourceSHA256: strings.Repeat("a", 64), PackageSHA256: strings.Repeat("b", 64), Revision: strings.Repeat("c", 40), Signer: tc.fpr}
			raw := klptest.Module(klptest.Options{Modinfo: "name=" + name + "\x00livepatch=Y\x00vermagic=" + tc.abi + " SMP modversions\x00"})
			post("/api/builder/jobs/1/result", model.BuildResult{Builder: "native", JobStartedAt: &task.Job.StartedAt, Success: true, ModuleName: name, ModuleBase64: base64.StdEncoding.EncodeToString(raw), DistributionProof: &proof}, 200)
			if _, _, _, err := s.approveJob(1, "operator"); err == nil {
				t.Fatal("approved without independent package receipt")
			}
			dir := filepath.Join(s.cfg.DataDir, "distribution-proofs")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			data, _ := json.Marshal(proof)
			if err := os.WriteFile(filepath.Join(dir, track+".json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := s.approveJob(1, "operator"); err == nil {
				t.Fatal("approved without independent fixed-release receipt")
			}
			installFixedReceipt(t, dir, track, fixed)
			if _, _, _, err := s.approveJob(1, "operator"); err == nil {
				t.Fatal("approved with release pins alone")
			}
			content, err := os.ReadFile(s.patchFile(task.Job.PatchIDs[0]))
			if err != nil {
				t.Fatal(err)
			}
			installCandidateReceipt(t, dir, proof, *fixed, content, "")
			if err := os.WriteFile(s.patchFile(task.Job.PatchIDs[0]), append(append([]byte{}, content...), '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := s.approveJob(1, "operator"); err == nil {
				t.Fatal("approved corrupted stored patch")
			}
			if err := os.WriteFile(s.patchFile(task.Job.PatchIDs[0]), content, 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := s.approveJob(1, "operator"); err != nil {
				t.Fatal(err)
			}
			url := "/artifacts/" + track + "/" + name + ".ko"
			get := func(want int) {
				req := httptest.NewRequest("GET", url, nil)
				req.Header.Set("Authorization", "Bearer native-token")
				rec := httptest.NewRecorder()
				s.Handler().ServeHTTP(rec, req)
				if rec.Code != want {
					t.Fatalf("artifact http %d, want %d", rec.Code, want)
				}
			}
			// A new signing key also needs the independently reviewed historical bytes.
			if err := os.WriteFile(s.patchFile(task.Job.PatchIDs[0]), []byte("damaged"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.previousSigningCandidate(track, SigningKey{ID: "rotation"}, t.TempDir(), true, nil); err == nil || !strings.Contains(err.Error(), "SHA256") {
				t.Fatalf("rotation did not check historical patch: %v", err)
			}
			if err := os.WriteFile(s.patchFile(task.Job.PatchIDs[0]), content, 0600); err != nil {
				t.Fatal(err)
			}
			get(200)
			if err := s.store.Update(func(st *State) error { st.Hosts[host.ID].Status.Distribution = &wrong; return nil }); err != nil {
				t.Fatal(err)
			}
			get(404)
			if err := s.store.Update(func(st *State) error { st.Hosts[host.ID].Status.Distribution = &identity; return nil }); err != nil {
				t.Fatal(err)
			}
			s.store.View(func(st *State) {
				want := s.desired(st, host)
				if want.Track != track || want.Version != 1 || want.ModuleName != name || want.Blocked || !strings.Contains(want.URL, track) {
					t.Fatal(want)
				}
				if st.Patches[0].Source != tc.d || !st.job(1).SigningArtifacts["fleet"].Signed {
					t.Fatal("lost source or signature")
				}
				other := *host
				other.Status.Distribution = &wrong
				if s.desired(st, &other).Version != 0 {
					t.Fatal("cross-build rollout")
				}
				other.Status.Distribution = nil
				if !s.desired(st, &other).Blocked {
					t.Fatal("legacy uname-only native recipient")
				}
				other.Status = host.Status
				other.Status.EnrolledCerts = map[string]string{"fleet": "not_enrolled"}
				if !s.desired(st, &other).Blocked {
					t.Fatal("missing MOK")
				}
			})
		})
	}
}

// This opt-in test signs a copy of a previously verified module with a fresh
// local certificate. It never loads the module or contacts a running service.
func TestDistributionCompiledArtifactCMS(t *testing.T) {
	module, track := os.Getenv("KPCTL_TEST_NATIVE_MODULE"), os.Getenv("KPCTL_TEST_NATIVE_TRACK")
	if module == "" && track == "" {
		t.Skip("requires compiled native module and track")
	}
	k, ok := model.DistributionTrack(track)
	if !ok {
		t.Fatal("invalid track")
	}
	if err := klpcheck.CheckTarget(module, k.ABI, model.NativeModuleName(track, 1)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(module)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "module.ko")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	key := testSigningKey(t, "native-smoke", true)
	key.SignCommand[0] = "/usr/bin/kmodsign"
	cert, err := os.ReadFile(key.Cert)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := signModule(key, track, path, signingBytesSHA256(raw), cert)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("verified CMS %s sha256 %s", k.ABI, sum)
}

// Exercise the real Python HTTPS client with an already compiled release delta.
// The native toolchain run supplies one module and its exact patch as a pair.
func TestDistributionVerifiedReleaseTransport(t *testing.T) {
	bundle := os.Getenv("KPCTL_TEST_NATIVE_RELEASE")
	if bundle == "" {
		t.Skip("requires an archived pair of authenticated release inputs")
	}
	var sample struct {
		Base               model.DistributionProof
		Fixed              model.FixedRelease
		Module, Patch, Pin string
	}
	b, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &sample); err != nil {
		t.Fatal(err)
	}
	k, ok := model.DistributionTrack(sample.Base.Track)
	if !ok || !sample.Base.Valid(k.Track()) || !sample.Fixed.ValidFor(k, sample.Fixed.Revision) {
		t.Fatal("invalid package receipts")
	}
	s := newAutoServer(t, AutoRollout{})
	key := testSigningKey(t, "canary", true)
	key.SignCommand[0] = "/usr/bin/kmodsign"
	s.cfg.Signing = &SigningConfig{Mode: "always", Keys: []SigningKey{key}}
	host := signingHost(map[string]string{"canary": "enrolled"})
	host.TokenHash = hashToken("host-test-token")
	host.Status.Kernel = k.ABI
	host.Status.Distribution = &k
	if err := s.store.Update(func(st *State) error { st.Hosts[host.ID] = host; return nil }); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.cfg.DataDir, "distribution-proofs")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(sample.Base)
	if err := os.WriteFile(filepath.Join(dir, k.Track()+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	installFixedReceipt(t, dir, k.Track(), &sample.Fixed)
	patchBody, err := os.ReadFile(sample.Patch)
	if err != nil {
		t.Fatal(err)
	}
	pinBody, err := os.ReadFile(sample.Pin)
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(patchBody))
	pinDir := filepath.Join(dir, k.Track(), sample.Fixed.Revision)
	if err := os.MkdirAll(pinDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pinDir, sum+".json"), pinBody, 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(s.Handler())
	defer srv.Close()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "ca"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "token"), []byte("builder-token-0123456789"), 0600); err != nil {
		t.Fatal(err)
	}
	const worker = `import importlib.util,json,sys
from pathlib import Path
from unittest.mock import patch
directory, url, sample = Path(sys.argv[1]),sys.argv[2],json.loads(Path(sys.argv[3]).read_text())
deploy=Path("../../deploy").resolve()
sys.path.insert(0,str(deploy))
spec=importlib.util.spec_from_file_location("driver",deploy/"kpctl-native-builder.py")
worker=importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)
client=worker.Controller(dict(controller_url=url,token_file=directory/"token",ca_file=directory/"ca"))
base, fixed = sample["Base"],sample["Fixed"]
track=base["track"]
delta=Path(sample["Patch"]).read_text()
artifact=Path(sample["Module"])
out=client.request("/api/builder/kernels/"+track+"/discovered",dict(expected_active=[],patches=[dict(commit=fixed["revision"],fixed_release=fixed,content=delta,title="Verified package delta")]))
assert out["added_patches"]==1
def existing_module(plan,inputs,version,patches,work):
    assert patches==[delta.encode()] and version==1
    return artifact.stem,artifact
with patch.object(worker,"compile_module",side_effect=existing_module):
    worker.work_once(client,dict(distro=track.split("__")[1],release=track.split("__")[2]),{"proof":base},"native",directory)
`
	cmd := exec.Command("python3", "-B", "-c", worker, work, srv.URL, bundle)
	// A native build environment can instead run both unmodified collect and
	// work commands against this ephemeral TLS controller and its test CA.
	if runner := os.Getenv("KPCTL_TEST_NATIVE_RUNNER"); runner != "" {
		cmd = exec.Command(runner, work, srv.URL, bundle)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("worker %v: %s", err, out)
	}
	if _, _, _, err := s.approveJob(1, "fixture"); err != nil {
		t.Fatal(err)
	}
	var want model.DesiredPatch
	s.store.View(func(st *State) { want = s.desired(st, host) })
	if want.Blocked || want.Version != 1 {
		t.Fatal(want)
	}
	req := httptest.NewRequest("GET", want.URL, nil)
	req.Header.Set("Authorization", "Bearer host-test-token")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || signingBytesSHA256(rec.Body.Bytes()) != want.SHA256 {
		t.Fatalf("download HTTP %d", rec.Code)
	}
	t.Logf("approved and downloaded signed module for %s, sha256 %s", k.ABI, want.SHA256)
}

func TestIncrementalCandidateConcurrencyAndIndependentPaths(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	k := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-55-amd64", Version: "6.1.192-1", BuildID: strings.Repeat("1", 40)}
	track := k.Track()
	submit := func(file, from, to, rev, parent string, active []string, want int) string {
		t.Helper()
		patch := fmt.Sprintf("diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-%s\n+%s\n", file, file, file, file, from, to)
		fixed := model.FixedRelease{ABI: k.ABI, Version: "6.1.192-" + to, Revision: strings.Repeat(rev, 40), SourceSHA256: strings.Repeat("a", 64), PackageSHA256: strings.Repeat("b", 64), Signer: "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"}
		req := model.DiscoveredRequest{ExpectedActive: active, Patches: []model.DiscoveredPatch{{FixedRelease: &fixed, Commit: fixed.Revision, Content: patch, ParentCandidate: parent}}}
		b, _ := json.Marshal(req)
		callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/discovered", string(b), want)
		return fmt.Sprintf("%s/%x", fixed.Revision, sha256.Sum256([]byte(patch)))
	}
	first := submit("fs/x.c", "1", "2", "a", "", []string{}, 200)
	side := submit("net/y.c", "1", "2", "a", "", []string{first}, 200)
	if err := s.store.Update(func(st *State) error {
		j := st.job(2)
		j.Status = model.JobReleased
		st.track(track).RingVersions[1] = j.Version
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	submit("fs/x.c", "2", "3", "b", first, []string{first}, 409)
	submit("fs/x.c", "1", "3", "b", "", []string{first, side}, 409)
	second := submit("fs/x.c", "2", "3", "b", first, []string{first, side}, 200)
	submit("fs/x.c", "2", "3", "b", first, []string{first, side}, 200)
	if err := s.store.Update(func(st *State) error {
		j := st.job(3)
		base := model.DistributionProof{Track: track, Revision: strings.Repeat("e", 40), SourceSHA256: strings.Repeat("0", 64), PackageSHA256: strings.Repeat("1", 64), Signer: st.Patches[0].FixedRelease.Signer}
		j.DistributionProof = &base
		j.ModuleName = model.NativeModuleName(track, j.Version)
		dir := filepath.Join(s.cfg.DataDir, "distribution-proofs")
		for _, p := range st.Patches {
			body, err := os.ReadFile(s.patchFile(p.ID))
			if err != nil {
				return err
			}
			installCandidateReceipt(t, dir, base, *p.FixedRelease, body, p.ParentCandidate)
			installFixedReceipt(t, dir, track, p.FixedRelease)
		}
		data, _ := json.Marshal(base)
		if err := os.WriteFile(filepath.Join(dir, track+".json"), data, 0600); err != nil {
			return err
		}
		if err := s.checkDistributionProof(st, j); err != nil {
			return err
		}
		incomplete := *j
		incomplete.PatchIDs = j.PatchIDs[1:]
		if s.checkDistributionProof(st, &incomplete) == nil {
			t.Fatal("approved missing predecessor")
		}
		j.Status = model.JobFailed
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.store.View(func(st *State) {
		if len(st.Patches) != 3 || st.job(3).PatchIDs[2] != st.Patches[2].ID || st.Patches[2].CandidateID != second || len(st.job(3).PatchIDs) != 3 || len(st.job(2).PatchIDs) != 2 || st.track(track).RingVersions[1] != 2 || st.job(2).Status != model.JobReleased {
			t.Fatal("lost or duplicated released candidate")
		}
	})
}

func TestReviewedCandidatePolling(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	k := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-56-amd64", Version: "6.1.186-1", BuildID: strings.Repeat("1", 40)}
	track := k.Track()
	base := model.DistributionProof{Track: track, Revision: strings.Repeat("2", 40), SourceSHA256: strings.Repeat("3", 64), PackageSHA256: strings.Repeat("4", 64), Signer: "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"}
	fixed := model.FixedRelease{ABI: "6.1.0-57-amd64", Version: "6.1.187-1", Revision: strings.Repeat("a", 40), SourceSHA256: strings.Repeat("5", 64), PackageSHA256: strings.Repeat("6", 64), Signer: base.Signer}
	delta := "diff --git a/fs/x.c b/fs/x.c\n--- a/fs/x.c\n+++ b/fs/x.c\n@@ -1 +1 @@\n-old\n+new\n"
	id := fmt.Sprintf("%s/%x", fixed.Revision, sha256.Sum256([]byte(delta)))
	dir := filepath.Join(s.cfg.DataDir, "distribution-proofs")
	installCandidateReceipt(t, dir, base, fixed, []byte(delta), "")
	poll := func(capable bool, status int) model.BuildTask {
		t.Helper()
		req := model.NextJobRequest{Builder: "native", NativeTrack: track, CanCollectReviewed: capable}
		data, _ := json.Marshal(req)
		result := callBuilderAPI(t, s, "POST", "/api/builder/next", string(data), status)
		var task model.BuildTask
		if status == 200 {
			if err := json.Unmarshal([]byte(result), &task); err != nil {
				t.Fatal(err)
			}
		}
		return task
	}
	poll(true, 204)
	data, _ := json.Marshal(base)
	if err := os.WriteFile(filepath.Join(dir, track+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	poll(true, 204)
	installFixedReceipt(t, dir, track, &fixed)
	child := fixed
	child.Revision = strings.Repeat("b", 40)
	child.Version, child.ABI = "6.1.188-1", "6.1.0-58-amd64"
	installFixedReceipt(t, dir, track, &child)
	installCandidateReceipt(t, dir, base, child, []byte(strings.ReplaceAll(delta, "+new", "+newer")), id)
	poll(false, 204)
	task := poll(true, 200)
	if len(task.ReviewedCandidates) != 1 || task.ReviewedCandidates[0].Pin.CandidateID != id {
		t.Fatal(task)
	}
	post := func(status int) {
		t.Helper()
		req := model.DiscoveredRequest{ReviewedBase: &base, ExpectedActive: []string{}, Patches: []model.DiscoveredPatch{{Commit: fixed.Revision, FixedRelease: &fixed, Content: delta, Title: "test"}}}
		data, _ := json.Marshal(req)
		callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/discovered", string(data), status)
	}
	if err := os.Remove(filepath.Join(dir, track, id+".json")); err != nil {
		t.Fatal(err)
	}
	post(409)
	installCandidateReceipt(t, dir, base, fixed, []byte(delta), "")
	post(200)
	post(200) // retry after a lost submission response
	task = poll(true, 200)
	if task.Job.ID != 1 || len(task.Patches) != 1 || len(task.ReviewedCandidates) != 0 {
		t.Fatalf("expected queued cumulative build first: %+v", task)
	}
	task = poll(true, 200)
	if len(task.ReviewedCandidates) != 1 || task.ReviewedCandidates[0].Pin.Fixed != child ||
		task.ReviewedCandidates[0].Previous == nil || task.ReviewedCandidates[0].Previous.CandidateID != id {
		t.Fatalf("expected incremental candidate with active parent: %+v", task)
	}
}

func TestDistributionAutoPinAndDiscoveryFlow(t *testing.T) {
	for _, tc := range []struct {
		name, distro, rel, baseABI, baseVer, fixedABI, fixedVer, signer string
	}{
		{"debian12", "debian", "12", "6.1.0-57-amd64", "6.1.192-1", "6.1.0-58-amd64", "6.1.192-2", "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newAutoServer(t, AutoRollout{})
			key := testSigningKey(t, "fleet", true)
			s.cfg.Signing = &SigningConfig{Mode: "always", Keys: []SigningKey{key}}
			k := model.DistributionKernel{Distro: tc.distro, Release: tc.rel, Arch: "amd64", ABI: tc.baseABI, Version: tc.baseVer, BuildID: strings.Repeat("1", 40)}
			track := k.Track()
			base := model.DistributionProof{Track: track, Revision: strings.Repeat("2", 40), SourceSHA256: strings.Repeat("3", 64), PackageSHA256: strings.Repeat("4", 64), Signer: tc.signer}
			fixed := model.FixedRelease{ABI: tc.fixedABI, Version: tc.fixedVer, Revision: strings.Repeat("a", 40), SourceSHA256: strings.Repeat("5", 64), PackageSHA256: strings.Repeat("6", 64), Signer: base.Signer}
			delta := "diff --git a/fs/x.c b/fs/x.c\n--- a/fs/x.c\n+++ b/fs/x.c\n@@ -1 +1 @@\n-old\n+new\n"

			baseJSON, _ := json.Marshal(base)
			// 빌더 토큰으로는 기준 승인 핀 등록 불가 (관리자 전용)
			callBuilderAPI(t, s, "POST", "/api/distribution-proofs/base", string(baseJSON), 401)
			// Debian 13 은 관리자도 등록 차단
			trixie := model.DistributionKernel{Distro: "debian", Release: "13", Arch: "amd64", ABI: "6.12.118+deb13-amd64", Version: "6.12.118-1", BuildID: strings.Repeat("9", 40)}
			trixieProof := model.DistributionProof{Track: trixie.Track(), Revision: strings.Repeat("2", 40), SourceSHA256: strings.Repeat("3", 64), PackageSHA256: strings.Repeat("4", 64), Signer: "5E04A1E3223A19A20706E20F9904613D4CCE68C6"}
			trixieJSON, _ := json.Marshal(trixieProof)
			callAPI(t, s, "POST", "/api/distribution-proofs/base", string(trixieJSON), 409)

			// 관리자가 기준 승인 핀 자동 등록
			callAPI(t, s, "POST", "/api/distribution-proofs/base", string(baseJSON), 200)

			pollReq, _ := json.Marshal(model.NextJobRequest{Builder: "native-" + tc.name, NativeTrack: track, CanCollectReviewed: true, CanAutoDiscover: true})
			// native_auto_pin 꺼짐 상태에서는 auto_discover 반환 안 함 + auto_pin 제출 거부
			callBuilderAPI(t, s, "POST", "/api/builder/next", string(pollReq), 204)
			discReq, _ := json.Marshal(model.DiscoveredRequest{
				ReviewedBase:   &base,
				AutoPin:        true,
				ExpectedActive: []string{},
				Patches:        []model.DiscoveredPatch{{Commit: fixed.Revision, FixedRelease: &fixed, Content: delta, Title: tc.fixedVer + " (fs/x.c)"}},
			})
			callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/discovered", string(discReq), 403)

			// native_auto_pin 켜기 → 첫 폴링에서 auto_discover=true, 직후 쿨다운 204, refresh 요청 시 다시 auto_discover=true
			callAPI(t, s, "POST", "/api/settings", `{"native_auto_pin":true}`, 200)
			var task model.BuildTask
			if err := json.Unmarshal([]byte(callBuilderAPI(t, s, "POST", "/api/builder/next", string(pollReq), 200)), &task); err != nil {
				t.Fatal(err)
			}
			if !task.AutoDiscover || task.Job.ID != 0 {
				t.Fatalf("expected auto_discover task, got %+v", task)
			}
			callBuilderAPI(t, s, "POST", "/api/builder/next", string(pollReq), 204)
			callAPI(t, s, "POST", "/api/kernels/"+track+"/refresh", "", 200)
			if err := json.Unmarshal([]byte(callBuilderAPI(t, s, "POST", "/api/builder/next", string(pollReq), 200)), &task); err != nil {
				t.Fatal(err)
			}
			if !task.AutoDiscover {
				t.Fatalf("expected auto_discover after refresh, got %+v", task)
			}

			// 빌더가 시험 컴파일 통과한 후보를 auto_pin=true 로 제출 → fixed-proof·candidate-proof 자동 저장 + Job 1 생성
			callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/discovered", string(discReq), 200)

			// 다음 폴링에서 Job 1 배정 → 모듈 업로드 → 별도 수동 파일 복사 없이 바로 승인 통과
			if err := json.Unmarshal([]byte(callBuilderAPI(t, s, "POST", "/api/builder/next", string(pollReq), 200)), &task); err != nil {
				t.Fatal(err)
			}
			if task.Job.ID != 1 || len(task.Patches) != 1 {
				t.Fatalf("expected queued job 1, got %+v", task)
			}
			name := model.NativeModuleName(track, 1)
			raw := klptest.Module(klptest.Options{Modinfo: "name=" + name + "\x00livepatch=Y\x00vermagic=" + k.ABI + " SMP modversions\x00"})
			resBody, _ := json.Marshal(model.BuildResult{Builder: "native-" + tc.name, JobStartedAt: &task.Job.StartedAt, Success: true, ModuleName: name, ModuleBase64: base64.StdEncoding.EncodeToString(raw), DistributionProof: &base})
			callBuilderAPI(t, s, "POST", "/api/builder/jobs/1/result", string(resBody), 200)
			if _, _, _, err := s.approveJob(1, "operator"); err != nil {
				t.Fatalf("approveJob after auto-pin failed: %v", err)
			}
		})
	}
}

// 자동 핀: 정규화되지 않은 CVE 표기도 저장한 핀(정규화)과 같게 비교되어야 하고,
// 이미 있는 candidate-proof 가 다르면 덮어쓰지 않고 409 로 거부하며 패치 파일·ID 를 남기지 않습니다.
func TestDistributionAutoPinCVENormalizationAndPinConflict(t *testing.T) {
	setup := func(t *testing.T) (*Server, string, model.FixedRelease, model.DistributionProof, string) {
		s := newAutoServer(t, AutoRollout{})
		k := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-1", BuildID: strings.Repeat("1", 40)}
		track := k.Track()
		base := model.DistributionProof{Track: track, Revision: strings.Repeat("2", 40), SourceSHA256: strings.Repeat("3", 64), PackageSHA256: strings.Repeat("4", 64), Signer: "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"}
		fixed := model.FixedRelease{ABI: "6.1.0-58-amd64", Version: "6.1.192-2", Revision: strings.Repeat("a", 40), SourceSHA256: strings.Repeat("5", 64), PackageSHA256: strings.Repeat("6", 64), Signer: base.Signer}
		baseJSON, _ := json.Marshal(base)
		callAPI(t, s, "POST", "/api/distribution-proofs/base", string(baseJSON), 200)
		callAPI(t, s, "POST", "/api/settings", `{"native_auto_pin":true}`, 200)
		return s, track, fixed, base, "diff --git a/fs/x.c b/fs/x.c\n--- a/fs/x.c\n+++ b/fs/x.c\n@@ -1 +1 @@\n-old\n+new\n"
	}
	discover := func(base model.DistributionProof, fixed model.FixedRelease, delta string) string {
		req, _ := json.Marshal(model.DiscoveredRequest{
			ReviewedBase: &base, AutoPin: true, ExpectedActive: []string{},
			Patches: []model.DiscoveredPatch{{Commit: fixed.Revision, FixedRelease: &fixed, Content: delta, Title: "fix (fs/x.c)",
				CVEs: []string{"cve-2026-0002, CVE-2026-0001", "CVE-2026-0001"}}},
		})
		return string(req)
	}

	t.Run("raw CVEs accepted", func(t *testing.T) {
		s, track, fixed, base, delta := setup(t)
		callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/discovered", discover(base, fixed, delta), 200)
		s.store.View(func(st *State) {
			if len(st.Patches) != 1 || !slices.Equal(st.Patches[0].CVEs, []string{"CVE-2026-0001", "CVE-2026-0002"}) {
				t.Fatalf("patch CVEs: %+v", st.Patches)
			}
		})
		if _, err := os.Stat(s.patchFile("p" + leftPad(1))); err != nil {
			t.Fatalf("committed patch file missing: %v", err)
		}
		// 같은 내용으로 다시 설치하면 충돌이 아님 (멱등)
		sum := fmt.Sprintf("%x", sha256.Sum256([]byte(delta)))
		if err := s.installAutoCandidatePins(base, fixed, []string{"fs/x.c"}, []string{"CVE-2026-0001", "CVE-2026-0002"}, "", "fix (fs/x.c)", sum); err != nil {
			t.Fatalf("identical pin reinstall: %v", err)
		}
	})

	t.Run("conflicting pin rejected", func(t *testing.T) {
		s, track, fixed, base, delta := setup(t)
		sum := fmt.Sprintf("%x", sha256.Sum256([]byte(delta)))
		pinPath := filepath.Join(s.cfg.DataDir, "distribution-proofs", track, fixed.Revision, sum+".json")
		operator := model.DistributionCandidateProof{Base: base, Fixed: fixed, Paths: []string{"fs/x.c"}, CVEs: []string{"CVE-2026-9999"},
			SHA256: sum, CandidateID: fixed.Revision + "/" + sum, Title: "operator reviewed"}
		if err := writeProofAtomic(pinPath, operator); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(pinPath)
		callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/discovered", discover(base, fixed, delta), 409)
		if after, _ := os.ReadFile(pinPath); string(after) != string(before) {
			t.Fatalf("operator pin overwritten:\n%s", after)
		}
		s.store.View(func(st *State) {
			if st.NextPatchID != 0 || len(st.Patches) != 0 || len(st.Jobs) != 0 {
				t.Fatalf("ghost state: next=%d patches=%d jobs=%d", st.NextPatchID, len(st.Patches), len(st.Jobs))
			}
		})
		if _, err := os.Stat(s.patchFile("p" + leftPad(1))); !os.IsNotExist(err) {
			t.Fatalf("orphan patch file: %v", err)
		}
	})
}

func TestNativeUpstreamReportValidation(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	k12 := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-3", BuildID: strings.Repeat("1", 40)}
	k13 := model.DistributionKernel{Distro: "debian", Release: "13", Arch: "amd64", ABI: "6.12.118+deb13-amd64", Version: "6.12.118-1", BuildID: strings.Repeat("2", 40)}
	track12, track13 := k12.Track(), k13.Track()

	postJSON := func(track string, body any, want int) {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/upstream", string(b), want)
	}

	postJSON(track12, model.UpstreamReport{LatestTag: "debian/6.1.192-3"}, 200)
	s.store.View(func(st *State) {
		u := st.Upstream[track12]
		if u == nil || u.LatestTag != "debian/6.1.192-3" || u.CheckedAt.IsZero() {
			t.Fatalf("unexpected upstream after first report: %+v", u)
		}
	})
	postJSON(track12, model.UpstreamReport{LatestTag: "debian/6.1.192-3_deb12u1"}, 200)

	emptyStr := ""
	nonEmpty := "reason"
	for _, tc := range []struct {
		name string
		req  model.UpstreamReport
	}{
		{"ubuntu tag", model.UpstreamReport{LatestTag: "Ubuntu-6.8.0-90.90"}},
		{"collected_tag", model.UpstreamReport{LatestTag: "debian/6.1.192-3", CollectedTag: "debian/6.1.192-3"}},
		{"problem non-empty", model.UpstreamReport{LatestTag: "debian/6.1.192-3", Problem: &nonEmpty}},
		{"problem empty", model.UpstreamReport{LatestTag: "debian/6.1.192-3", Problem: &emptyStr}},
		{"problem_kind", model.UpstreamReport{LatestTag: "debian/6.1.192-3", ProblemKind: "tag_fetch"}},
		{"problem_failure", model.UpstreamReport{LatestTag: "debian/6.1.192-3", ProblemFailure: &model.TrialFailure{}}},
		{"recovered", model.UpstreamReport{LatestTag: "debian/6.1.192-3", Recovered: true}},
		{"outside", model.UpstreamReport{LatestTag: "debian/6.1.192-3", Outside: &nonEmpty}},
		{"purged", model.UpstreamReport{LatestTag: "debian/6.1.192-3", Purged: &emptyStr}},
		{"empty object", model.UpstreamReport{}},
		{"raw tilde", model.UpstreamReport{LatestTag: "debian/6.1.192-3~deb12u1"}},
		{"wrong release", model.UpstreamReport{LatestTag: "debian/6.12.118-1"}},
		{"bad abi", model.UpstreamReport{LatestTag: "debian/6.1.192-3", LatestABI: "6.12.118+deb13-amd64"}},
		{"abi injection", model.UpstreamReport{LatestTag: "debian/6.1.192-3", LatestABI: "6.1.0-57-amd64 <b>"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postJSON(track12, tc.req, 400)
		})
	}
	callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track12+"/upstream", "", 400)

	s.store.View(func(st *State) {
		if got := st.Upstream[track12].LatestTag; got != "debian/6.1.192-3_deb12u1" {
			t.Fatalf("rejected requests mutated latest_tag to %q", got)
		}
	})

	// Debian 13은 형식 검증을 먼저 수행해 잘못된 태그는 400, 유효한 태그는 409를 반환합니다.
	postJSON(track13, model.UpstreamReport{LatestTag: "Ubuntu-6.8.0-90.90"}, 400)
	postJSON(track13, model.UpstreamReport{LatestTag: "debian/6.1.192-3"}, 400)
	postJSON(track13, model.UpstreamReport{LatestTag: "debian/6.12.118-1"}, 409)
	s.store.View(func(st *State) {
		if st.Upstream[track13] != nil {
			t.Fatalf("blocked release recorded upstream: %+v", st.Upstream[track13])
		}
	})
}

func TestNativeKernelFreshnessInStatus(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	key := testSigningKey(t, "fleet", true)
	s.cfg.Signing = &SigningConfig{Mode: "always", Keys: []SigningKey{key}}
	signer12 := "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"

	kLatest := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-58-amd64", Version: "6.1.192-3", BuildID: strings.Repeat("1", 40)}
	kTilde := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-3~deb12u1", BuildID: strings.Repeat("2", 40)}
	kJump := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-56-amd64", Version: "6.1.186-1", BuildID: strings.Repeat("3", 40)}
	kTrixie := model.DistributionKernel{Distro: "debian", Release: "13", Arch: "amd64", ABI: "6.12.118+deb13-amd64", Version: "6.12.118-1", BuildID: strings.Repeat("4", 40)}

	addHost := func(id string, k model.DistributionKernel) {
		h := signingHost(map[string]string{"fleet": "enrolled"})
		h.ID, h.Hostname = id, id
		h.Status.Kernel = k.ABI
		kc := k
		h.Status.Distribution = &kc
		if err := s.store.Update(func(st *State) error { st.Hosts[id] = h; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	addHost("host-latest", kLatest)
	addHost("host-tilde", kTilde)
	addHost("host-jump", kJump)
	addHost("host-trixie", kTrixie)

	installBase := func(track string) {
		proof := model.DistributionProof{
			Track: track, Revision: strings.Repeat("a", 40),
			SourceSHA256: strings.Repeat("b", 64), PackageSHA256: strings.Repeat("c", 64), Signer: signer12,
		}
		b, _ := json.Marshal(proof)
		callAPI(t, s, "POST", "/api/distribution-proofs/base", string(b), 200)
	}
	installBase(kLatest.Track())
	installBase(kTilde.Track())

	fetchHosts := func() map[string]*model.Host {
		t.Helper()
		raw := callAPI(t, s, "GET", "/api/status", "", 200)
		var resp model.StatusResponse
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatal(err)
		}
		out := make(map[string]*model.Host, len(resp.Hosts))
		for _, h := range resp.Hosts {
			out[h.ID] = h
		}
		return out
	}

	// 업스트림 보고 전에는 pending_release와 빈 최신 상태 유지
	hosts := fetchHosts()
	if hosts["host-latest"].NativeLatestVersion != "" || hosts["host-latest"].NativeKernelState != "" ||
		hosts["host-latest"].RolloutEligibility.Status != "pending_release" {
		t.Fatalf("before upstream report: %+v", hosts["host-latest"])
	}

	// 한 트랙에만 보고해도 같은 debian12 릴리스의 다른 트랙 호스트에 반영
	body, _ := json.Marshal(model.UpstreamReport{LatestTag: "debian/6.1.192-3", LatestABI: "6.1.0-57-amd64"})
	callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+kLatest.Track()+"/upstream", string(body), 200)

	hosts = fetchHosts()
	if h := hosts["host-tilde"]; h.NativeLatestABI != "6.1.0-57-amd64" {
		t.Fatalf("latest ABI not propagated: %+v", h)
	}
	if h := hosts["host-latest"]; h.NativeLatestVersion != "6.1.192-3" || h.NativeKernelState != "latest" ||
		h.RolloutEligibility == nil || h.RolloutEligibility.Status != "eligible" ||
		h.RolloutEligibility.Reason != "실행 커널이 확인된 최신 공식 Debian 릴리스입니다." {
		t.Fatalf("host-latest mismatch: %+v elig=%+v", h, h.RolloutEligibility)
	}
	if h := hosts["host-tilde"]; h.NativeLatestVersion != "6.1.192-3" || h.NativeKernelState != "behind" ||
		h.RolloutEligibility == nil || h.RolloutEligibility.Status != "pending_release" {
		t.Fatalf("host-tilde (~ ordering) mismatch: %+v elig=%+v", h, h.RolloutEligibility)
	}
	if h := hosts["host-jump"]; h.NativeLatestVersion != "6.1.192-3" || h.NativeKernelState != "behind" ||
		h.RolloutEligibility == nil || h.RolloutEligibility.Status != "pending_kernel_jump" {
		t.Fatalf("host-jump mismatch: %+v elig=%+v", h, h.RolloutEligibility)
	}
	if h := hosts["host-trixie"]; h.NativeLatestVersion != "" || h.NativeKernelState != "" ||
		h.RolloutEligibility == nil || h.RolloutEligibility.Status != "blocked_unsupported" {
		t.Fatalf("host-trixie mismatch: %+v elig=%+v", h, h.RolloutEligibility)
	}

	// 여러 Debian 12 트랙에 보고가 있으면 CheckedAt이 더 최근인 값을 우선 사용
	baseTime := time.Now().Add(-10 * time.Minute).UTC()
	if err := s.store.Update(func(st *State) error {
		u1 := st.upstream(kLatest.Track())
		u1.LatestTag, u1.CheckedAt = "debian/6.1.192-3", baseTime
		u2 := st.upstream(kTilde.Track())
		u2.LatestTag, u2.CheckedAt = "debian/6.1.192-3+deb12u1", baseTime.Add(time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	hosts = fetchHosts()
	if h := hosts["host-latest"]; h.NativeLatestVersion != "6.1.192-3+deb12u1" || h.NativeKernelState != "behind" ||
		h.RolloutEligibility.Status != "pending_release" {
		t.Fatalf("newest CheckedAt not applied: %+v elig=%+v", h, h.RolloutEligibility)
	}

	// 호스트가 최신 보고 버전보다 높아도 latest로 판정
	if err := s.store.Update(func(st *State) error {
		u1 := st.upstream(kLatest.Track())
		u1.LatestTag, u1.CheckedAt = "debian/6.1.192-3_deb12u1", baseTime.Add(2*time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	hosts = fetchHosts()
	if h := hosts["host-latest"]; h.NativeLatestVersion != "6.1.192-3~deb12u1" || h.NativeKernelState != "latest" ||
		h.RolloutEligibility.Status != "eligible" {
		t.Fatalf("host newer than latest mismatch: %+v elig=%+v", h, h.RolloutEligibility)
	}
	if h := hosts["host-tilde"]; h.NativeLatestVersion != "6.1.192-3~deb12u1" || h.NativeKernelState != "latest" ||
		h.RolloutEligibility.Status != "eligible" {
		t.Fatalf("host equal to tilde latest mismatch: %+v elig=%+v", h, h.RolloutEligibility)
	}

	// CheckedAt이 같으면 debCompare 기준 더 높은 버전을 선택
	if err := s.store.Update(func(st *State) error {
		u1 := st.upstream(kLatest.Track())
		u1.LatestTag, u1.CheckedAt = "debian/6.1.192-3_deb12u1", baseTime
		u2 := st.upstream(kTilde.Track())
		u2.LatestTag, u2.CheckedAt = "debian/6.1.192-3", baseTime
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	hosts = fetchHosts()
	if hosts["host-tilde"].NativeLatestVersion != "6.1.192-3" || hosts["host-tilde"].NativeKernelState != "behind" ||
		hosts["host-latest"].NativeKernelState != "latest" {
		t.Fatalf("equal CheckedAt tie-break mismatch: tilde=%+v latest=%+v", hosts["host-tilde"], hosts["host-latest"])
	}
}

func TestNativeCheckUpstreamTaskAndAutoDiscoverCooldown(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	k := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-1", BuildID: strings.Repeat("1", 40)}
	kNoBase := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-58-amd64", Version: "6.1.192-2", BuildID: strings.Repeat("2", 40)}
	track, trackNoBase := k.Track(), kNoBase.Track()

	base := model.DistributionProof{
		Track: track, Revision: strings.Repeat("2", 40),
		SourceSHA256: strings.Repeat("3", 64), PackageSHA256: strings.Repeat("4", 64),
		Signer: "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0",
	}
	baseJSON, _ := json.Marshal(base)
	callAPI(t, s, "POST", "/api/distribution-proofs/base", string(baseJSON), 200)

	poll := func(req model.NextJobRequest, want int) model.BuildTask {
		t.Helper()
		b, _ := json.Marshal(req)
		raw := callBuilderAPI(t, s, "POST", "/api/builder/next", string(b), want)
		var task model.BuildTask
		if want == 200 {
			if err := json.Unmarshal([]byte(raw), &task); err != nil {
				t.Fatal(err)
			}
		}
		return task
	}

	req := model.NextJobRequest{Builder: "native-deb12", NativeTrack: track, CanAutoDiscover: true, CanCheckUpstream: true}
	// CanCheckUpstream=false면 기존과 같이 204
	poll(model.NextJobRequest{Builder: "native-deb12", NativeTrack: track, CanAutoDiscover: true}, 204)

	// native_auto_pin=false에서 첫 폴링은 check_upstream=true, 직후 30분 쿨다운 204
	// (보고 전에는 CheckedAt을 올리지 않아 오래된 LatestTag가 다른 트랙의 최신 보고를 덮지 않음)
	task := poll(req, 200)
	if !task.CheckUpstream || task.AutoDiscover || task.Job.ID != 0 {
		t.Fatalf("expected check_upstream task, got %+v", task)
	}
	s.store.View(func(st *State) {
		u := st.upstream(track)
		if !u.CheckedAt.IsZero() || u.UpstreamCheckAt.IsZero() {
			t.Fatalf("check_upstream should advance UpstreamCheckAt only, got checked=%v upstream_check=%v", u.CheckedAt, u.UpstreamCheckAt)
		}
	})
	poll(req, 204)

	// 곧바로 native_auto_pin=true로 켜면 check_upstream 시각과 무관하게 auto_discover=true를 즉시 발급
	callAPI(t, s, "POST", "/api/settings", `{"native_auto_pin":true}`, 200)
	task = poll(req, 200)
	if !task.AutoDiscover || task.CheckUpstream || task.Job.ID != 0 {
		t.Fatalf("expected immediate auto_discover after enabling native_auto_pin, got %+v", task)
	}
	poll(req, 204)

	// native_auto_pin=true + 기준 영수증 있음 상태에서는 쿨다운이 지나도 check_upstream을 발급하지 않음
	if err := s.store.Update(func(st *State) error {
		old := time.Now().Add(-nativeDiscoveryInterval - time.Minute)
		st.upstream(track).CheckedAt = old
		st.upstream(track).UpstreamCheckAt = old
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	poll(req, 204)

	// 기준 영수증이 없는 트랙은 native_auto_pin=true여도 check_upstream 발급
	task = poll(model.NextJobRequest{Builder: "native-deb12-nobase", NativeTrack: trackNoBase, CanAutoDiscover: true, CanCheckUpstream: true}, 200)
	if !task.CheckUpstream || task.AutoDiscover {
		t.Fatalf("expected check_upstream without base proof, got %+v", task)
	}

	// native_auto_pin=false로 되돌리면 30분 경과한 트랙에서 check_upstream 재발급
	callAPI(t, s, "POST", "/api/settings", `{"native_auto_pin":false}`, 200)
	task = poll(req, 200)
	if !task.CheckUpstream || task.AutoDiscover {
		t.Fatalf("expected check_upstream after cooldown, got %+v", task)
	}
}
