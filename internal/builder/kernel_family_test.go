// 이 파일: Ubuntu 빌더가 네이티브 커널을 수집 대상에서 제외하는지 검사합니다.
package builder

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kpctl/internal/model"
)

func TestOlderControllerCannotMixKernelFamilies(t *testing.T) {
	const native = "native__debian__12__amd64__fixture"
	kernels := []model.HostKernel{
		{Kernel: native}, {Kernel: "6.1.0-57-amd64"}, {Kernel: "5.14.0-570.el9.x86_64"},
		{Kernel: "6.8.0-85-aws"}, {Kernel: "5.4.0-216-generic"}, {Kernel: "6.8.0-85-lowlatency"},
		{Kernel: "6.8.0-85-generic", Signature: "Ubuntu 6.8.0-85.85~22.04.1-generic 6.8.12"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/api/builder/kernels?family=ubuntu" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		json.NewEncoder(w).Encode(model.HostKernelsResponse{Kernels: kernels})
	}))
	defer server.Close()
	fakePublishedAPT(t, "noble", "6.8.0-85.85")
	b, err := New(&Config{ControllerURL: server.URL, Series: "noble", GitRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	result := b.build(model.BuildTask{Job: model.Job{ID: 1, Kernel: native}})
	if result.Success || !strings.Contains(result.Error, "네이티브 빌더") {
		t.Fatalf("native job on Ubuntu builder: %+v", result)
	}
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	if got := b.availableKernels(nil); len(got) != 0 || len(b.activeKernels) != 0 {
		t.Fatal("unexpected build targets", got, b.activeKernels)
	}
	for _, hk := range kernels {
		if model.IsDistributionKernelKey(hk.Kernel) {
			if k, err := b.autoKernel(hk); k.Kernel != "" || err != nil || strings.Contains(logs.String(), hk.Kernel) {
				t.Errorf("%s was not skipped silently: %v, %v, %s", hk.Kernel, k, err, &logs)
			}
		} else if !strings.Contains(logs.String(), "["+hk.Kernel+"] 자동 수집 준비 보류") {
			t.Errorf("lost Ubuntu warning for %s: %s", hk.Kernel, &logs)
		}
	}
}
