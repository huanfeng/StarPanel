package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"starpanel/internal/sysstat"
)

func TestSystemAPIReturnsSamples(t *testing.T) {
	app := &webApp{ctx: t.Context()}
	mux := http.NewServeMux()
	app.systemRoutes(mux)
	get := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/system", nil))
		return w
	}
	if w := get(); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("without sampler got %d", w.Code)
	}
	// 规则功能关闭时 activity 为零值，不应出错。
	app.stats = sysstat.New(time.Hour, 10, app.activity)
	go app.stats.Run(t.Context())
	deadline := time.Now().Add(2 * time.Second)
	for {
		w := get()
		var snap sysstat.Snapshot
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &snap) != nil {
			t.Fatalf("bad response %d %s", w.Code, w.Body.String())
		}
		if len(snap.History) == 1 && snap.Current.Goroutines > 0 && snap.Runtime.Version != "" {
			for query, want := range map[string]int{
				"?brief=1": 0,
				"?since=" + strconv.FormatInt(snap.Current.At.UnixMilli(), 10):                   0,
				"?since=" + strconv.FormatInt(snap.Current.At.Add(-time.Second).UnixMilli(), 10): 1,
			} {
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/system"+query, nil))
				var part sysstat.Snapshot
				if json.Unmarshal(w.Body.Bytes(), &part) != nil || len(part.History) != want || part.Current.Goroutines == 0 {
					t.Fatalf("%s: got %d samples, want %d", query, len(part.History), want)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no sample: %+v", snap)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
