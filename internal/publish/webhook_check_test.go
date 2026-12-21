package publish

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckWebhookReadsRedirectAndTextWithoutCredentials(t *testing.T) {
	target := "https://home.example.com:32001"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Key") != "" {
			t.Error("readback must not carry webhook credentials")
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, target+"/", http.StatusFound)
		case "/text":
			_, _ = io.WriteString(w, target)
		case "/stale":
			_, _ = io.WriteString(w, "https://home.example.com:31999")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	update := Update{Address: "198.51.100.1", Port: 32001, Transport: "tcp"}
	webhook := Webhook{BearerToken: "secret", Headers: map[string]string{"X-Key": "secret"}, CheckContains: ":#{port}"}
	for _, path := range []string{"/redirect", "/text"} {
		webhook.CheckURL = server.URL + path
		result, err := checkWebhook(context.Background(), webhook, update, nil)
		if err != nil || !result.OK || result.Expected != ":32001" {
			t.Fatalf("%s: %+v %v", path, result, err)
		}
	}
	webhook.CheckURL = server.URL + "/stale"
	result, err := checkWebhook(context.Background(), webhook, update, nil)
	if err == nil || result.OK || !strings.Contains(err.Error(), ":31999") {
		t.Fatalf("stale content must fail with what was observed: %+v %v", result, err)
	}
	webhook.CheckURL = server.URL + "/missing"
	if _, err := checkWebhook(context.Background(), webhook, update, nil); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("404 must fail, got %v", err)
	}
}

func TestCheckWebhookValidation(t *testing.T) {
	cases := map[string]Webhook{
		"需要同时填写回读地址": {CheckContains: ":#{port}"},
		"需要填写期望内容":   {CheckURL: "https://go.example.com/x"},
		"应包含":        {CheckURL: "https://go.example.com/x", CheckContains: "updated"},
		"有效的 HTTP":   {CheckURL: "ftp://go.example.com/x", CheckContains: ":#{port}"},
	}
	for want, webhook := range cases {
		if err := webhook.normalizeCheck(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want error containing %q, got %v", want, err)
		}
	}
	ok := Webhook{CheckURL: "https://go.example.com/#{rule_name}", CheckContains: " #{address} "}
	if err := ok.normalizeCheck(); err != nil || ok.CheckContains != "#{address}" {
		t.Fatalf("valid config rejected: %v %+v", err, ok)
	}
}
