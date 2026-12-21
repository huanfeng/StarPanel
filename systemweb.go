package main

import (
	"net/http"
	"strconv"

	"starpanel/internal/sysstat"
)

// activity 汇总所有穿透与转发规则的当前连接数和累计收发字节，供运行状态页计算吞吐。
func (a *webApp) activity() sysstat.Activity {
	var act sysstat.Activity
	m := a.rulesM()
	if m == nil {
		return act
	}
	for _, view := range m.List() {
		act.Connections += int64(view.Traffic.Active)
		act.BytesIn += view.Traffic.BytesIn
		act.BytesOut += view.Traffic.BytesOut
	}
	return act
}

func (a *webApp) systemRoutes(mux *http.ServeMux) {
	// ?brief=1 不返回历史（概览页只要当前值）；?since=<Unix 毫秒> 只返回该时间之后的采样，
	// 页面首次取全部历史，之后每次只增量取新点。
	mux.HandleFunc("GET /api/system", func(w http.ResponseWriter, r *http.Request) {
		if a.stats == nil {
			writeRuleJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "运行状态采样未启动"})
			return
		}
		snap := a.stats.Snapshot()
		query := r.URL.Query()
		if query.Get("brief") != "" {
			snap.History = []sysstat.Sample{}
		} else if ms, err := strconv.ParseInt(query.Get("since"), 10, 64); err == nil {
			newer := []sysstat.Sample{}
			for _, sample := range snap.History {
				if sample.At.UnixMilli() > ms { // 按毫秒比较，与页面拿到的时间精度一致
					newer = append(newer, sample)
				}
			}
			snap.History = newer
		}
		writeRuleJSON(w, http.StatusOK, snap)
	})
}
