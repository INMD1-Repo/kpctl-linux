// 이 파일: Debian 커널 CVE 목록의 다운로드를 공유하고 검증한 압축 스냅샷을 보관합니다.
package controller

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type debianCoverageCache struct {
	mu          sync.Mutex
	loading     chan struct{}
	feed        *debianInventory
	lastErr     error
	nextAttempt time.Time
	client      *http.Client
}

// 한 호출의 연결이 끊겨도 다른 호스트가 기다리는 다운로드는 자체 제한 시간까지 계속합니다.
func (cache *debianCoverageCache) inventory(ctx context.Context, dataDir string) (*debianInventory, error) {
	cache.mu.Lock()
	if cache.loading == nil && !time.Now().Before(cache.nextAttempt) {
		cache.loading = make(chan struct{})
		go cache.refresh(dataDir, cache.feed)
	}
	loading := cache.loading
	feed := cache.feed
	err := cache.lastErr
	cache.mu.Unlock()
	if feed != nil || loading == nil {
		return feed, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-loading:
		cache.mu.Lock()
		defer cache.mu.Unlock()
		return cache.feed, cache.lastErr
	}
}

func (cache *debianCoverageCache) refresh(dataDir string, previous *debianInventory) {
	path := filepath.Join(dataDir, "coverage", "debian-linux.json.gz")
	if previous == nil {
		previous, _ = readDebianCache(path)
	}
	feed := previous
	var err error
	if previous == nil || time.Since(previous.FetchedAt) >= 24*time.Hour || coverageStale(previous.FetchedAt) {
		feed, err = cache.download()
		if err == nil && previous != nil {
			for _, series := range debianCoverageSeries {
				if len(feed.Series[series])*10 < len(previous.Series[series])*9 {
					err = fmt.Errorf("%s linux CVE 목록이 10%% 넘게 줄었습니다", series)
					break
				}
			}
		}
		if err == nil {
			err = writeDebianCache(path, feed)
		}
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if err != nil {
		cache.feed = previous
		cache.lastErr = err
		cache.nextAttempt = time.Now().Add(5 * time.Minute)
	} else {
		cache.feed, cache.lastErr = feed, nil
		cache.nextAttempt = feed.FetchedAt.Add(24 * time.Hour)
	}
	close(cache.loading)
	cache.loading = nil
}

func (cache *debianCoverageCache) download() (*debianInventory, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, debianFeedURL, nil)
	if err != nil {
		return nil, err
	}
	client := cache.client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Debian Security Tracker HTTP %d", resp.StatusCode)
	}
	return importDebianInventory(resp.Body)
}

func readDebianCache(path string) (*debianInventory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	limited := &io.LimitedReader{R: z, N: 64<<20 + 1}
	dec := json.NewDecoder(limited)
	var feed debianInventory
	if err := dec.Decode(&feed); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF || limited.N == 0 {
		return nil, fmt.Errorf("Debian CVE 압축 캐시가 잘못되었습니다")
	}
	if err := feed.prepare(); err != nil {
		return nil, err
	}
	return &feed, nil
}

func writeDebianCache(path string, feed *debianInventory) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".debian-linux-*.gz")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	z := gzip.NewWriter(f)
	if err := json.NewEncoder(z).Encode(feed); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
