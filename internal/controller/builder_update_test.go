// 이 파일: 빌더 실행 파일을 교체했을 때 해시 캐시가 올바른 파일을 가리키는지 시험합니다.
package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 캐시 메타데이터는 실제로 해시한 열린 파일 기준이어야 하며, 같은 크기로 교체된
// 파일(mtime 만 다름)도 새로 해시해야 합니다.
func TestBuilderBinarySHACacheTracksHashedFile(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	dir := t.TempDir()
	s.cfg.BuilderBinary = filepath.Join(dir, "kpctl-builder")
	sumOf := func(b string) string { h := sha256.Sum256([]byte(b)); return hex.EncodeToString(h[:]) }

	if err := os.WriteFile(s.cfg.BuilderBinary, []byte("builder-A"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(s.cfg.BuilderBinary, old, old); err != nil {
		t.Fatal(err)
	}
	if sum, size := s.builderBinarySHA(); sum != sumOf("builder-A") || size != 9 {
		t.Fatalf("첫 해시 = %s %d", sum, size)
	}
	fi, err := os.Stat(s.cfg.BuilderBinary)
	if err != nil {
		t.Fatal(err)
	}
	if !s.binCache.mtime.Equal(fi.ModTime()) || s.binCache.size != fi.Size() || s.binCache.path != s.cfg.BuilderBinary {
		t.Fatalf("캐시 메타데이터가 해시한 파일과 다름: %v %d vs %v %d", s.binCache.mtime, s.binCache.size, fi.ModTime(), fi.Size())
	}

	// 같은 크기의 새 파일을 rename 으로 교체 (배포 스크립트의 원자 교체 모양)
	next := filepath.Join(dir, ".kpctl-builder.new")
	if err := os.WriteFile(next, []byte("builder-B"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, s.cfg.BuilderBinary); err != nil {
		t.Fatal(err)
	}
	if sum, _ := s.builderBinarySHA(); sum != sumOf("builder-B") {
		t.Fatalf("교체된 파일을 다시 해시하지 않음: %s", sum)
	}
	if sum, _ := s.builderBinarySHA(); sum != sumOf("builder-B") {
		t.Fatalf("캐시 재사용 결과가 다름: %s", sum)
	}
}
