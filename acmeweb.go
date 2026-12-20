package main

import (
	"crypto/tls"
	"errors"
	"net/http"

	"starpanel/internal/acme"
)

func (a *webApp) acmeM() *acme.Manager {
	a.featMu.RLock()
	defer a.featMu.RUnlock()
	return a.acme
}

// acmeCerts 把反代的证书请求转给 ACME 管理器。ACME 功能关闭时返回 (nil, nil)，
// 反代会回落到站点证书文件或默认证书。ACME 可在反代运行期间开关，所以每次请求都重新取用。
type acmeCerts struct{ a *webApp }

func (c acmeCerts) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m := c.a.acmeM(); m != nil {
		return m.GetCertificate(hello)
	}
	return nil, nil
}

func (a *webApp) acmeChallenge(host, token string) (string, bool) {
	if m := a.acmeM(); m != nil {
		return m.HTTP01Handler(host, token)
	}
	return "", false
}

func (a *webApp) acmeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/acme", func(w http.ResponseWriter, _ *http.Request) {
		m := a.acmeM()
		if m == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "settings": acme.PublicSettings{}, "certs": []acme.View{}, "disabled": true})
			return
		}
		writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "settings": m.Settings(), "certs": m.List()})
	})
	mux.HandleFunc("PUT /api/acme/settings", a.acmeSettings)
	mux.HandleFunc("POST /api/acme/certs", a.acmeCert)
	mux.HandleFunc("PUT /api/acme/certs/{id}", a.acmeCert)
	mux.HandleFunc("PATCH /api/acme/certs/{id}", a.acmeCert)
	mux.HandleFunc("DELETE /api/acme/certs/{id}", a.acmeCert)
	mux.HandleFunc("POST /api/acme/certs/{id}/run", a.acmeCert)
	mux.HandleFunc("GET /api/acme/logs", func(w http.ResponseWriter, _ *http.Request) {
		m := a.acmeM()
		if m == nil {
			featureOff(w)
			return
		}
		writeRuleJSON(w, http.StatusOK, map[string]any{"events": m.Logs()})
	})
}

func (a *webApp) acmeSettings(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.acmeM()
	if m == nil {
		featureOff(w)
		return
	}
	var settings acme.Settings
	if !decodeWebJSON(w, r, &settings) {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "设置 JSON 无效"})
		return
	}
	public, err := m.SetSettings(settings)
	if err != nil {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, map[string]any{"settings": public})
}

func (a *webApp) acmeCert(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.acmeM()
	if m == nil {
		featureOff(w)
		return
	}
	id := r.PathValue("id")
	var view acme.View
	var err error
	switch {
	case r.Method == http.MethodDelete:
		if err = m.Delete(id); err == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{})
			return
		}
	case r.Method == http.MethodPatch:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeWebJSON(w, r, &body) || body.Enabled == nil {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
			return
		}
		view, err = m.SetEnabled(id, *body.Enabled)
	case r.Method == http.MethodPost && id != "":
		if err = m.RunNow(id); err == nil {
			for _, v := range m.List() {
				if v.Cert.ID == id {
					view = v
				}
			}
		}
	default:
		var cert acme.Certificate
		if !decodeWebJSON(w, r, &cert) {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "证书 JSON 无效"})
			return
		}
		if r.Method == http.MethodPut {
			view, err = m.Update(id, cert)
		} else {
			view, err = m.Create(cert)
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, acme.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeRuleJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, view)
}
