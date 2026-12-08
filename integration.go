package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"easypanel/internal/publish"
	"easypanel/internal/rules"
)

const secretSizeLimit = 4096

func environmentSecret(name string) (string, error) {
	value, path := os.Getenv(name), os.Getenv(name+"_FILE")
	if value != "" && path != "" {
		return "", fmt.Errorf("configure either %s or %s_FILE", name, name)
	}
	if path != "" {
		file, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("open %s_FILE: %w", name, err)
		}
		defer file.Close()
		content, err := io.ReadAll(io.LimitReader(file, secretSizeLimit+1))
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", name, err)
		}
		value = strings.TrimSuffix(strings.TrimSuffix(string(content), "\n"), "\r")
	}
	if len(value) > secretSizeLimit || strings.ContainsAny(value, "\x00\r\n") {
		return "", fmt.Errorf("invalid value for %s", name)
	}
	return value, nil
}

type ruleIntegration struct {
	ruleID      string
	tokenDigest [32]byte
}

func loadRuleIntegration() (*ruleIntegration, error) {
	token, err := environmentSecret("EASYPANEL_API_TOKEN")
	if err != nil {
		return nil, err
	}
	ruleID := os.Getenv("EASYPANEL_API_RULE_ID")
	if token == "" && ruleID == "" {
		return nil, nil
	}
	if len(token) < 32 || len(token) > 256 || strings.ContainsFunc(token, func(r rune) bool {
		return r < '!' || r > '~'
	}) {
		return nil, fmt.Errorf("EASYPANEL_API_TOKEN must contain 32–256 printable ASCII characters without spaces")
	}
	if decoded, err := hex.DecodeString(ruleID); err != nil || len(decoded) != 12 || strings.ToLower(ruleID) != ruleID {
		return nil, fmt.Errorf("EASYPANEL_API_RULE_ID must be a 24-character lowercase hexadecimal rule ID")
	}
	return &ruleIntegration{ruleID: ruleID, tokenDigest: sha256.Sum256([]byte(token))}, nil
}

type ruleEndpoint struct {
	RuleID         string    `json:"rule_id"`
	Enabled        bool      `json:"enabled"`
	State          string    `json:"state"`
	Protocol       string    `json:"protocol"`
	Endpoint       string    `json:"endpoint,omitempty"`
	PublicVerified bool      `json:"public_verified"`
	CheckedAt      time.Time `json:"checked_at,omitzero"`
}

func (integration *ruleIntegration) endpoint(current func() *rules.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Authorization")
		if len(values) != 1 || !integration.authorized(values[0]) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.PathValue("id") != integration.ruleID {
			http.NotFound(w, r)
			return
		}
		manager := current()
		if manager == nil {
			http.Error(w, "rules feature is disabled", http.StatusServiceUnavailable)
			return
		}
		for _, view := range manager.List() {
			if view.Rule.ID != integration.ruleID || view.Rule.Mode != "stun" {
				continue
			}
			state := view.Status.Phase
			if state == "" {
				state = "pending"
			}
			response := ruleEndpoint{
				RuleID: view.Rule.ID, Enabled: view.Rule.Enabled, State: state,
				Protocol: view.Rule.Protocol, CheckedAt: view.Status.CheckedAt,
			}
			if mapped, err := netip.ParseAddrPort(view.Status.Mapped); err == nil && view.Rule.Enabled && publish.PublicEndpoint(mapped) {
				response.Endpoint = mapped.String()
				response.PublicVerified = state == "reachable"
			}
			writeRuleJSON(w, http.StatusOK, response)
			return
		}
		http.NotFound(w, r)
	}
}

func (integration *ruleIntegration) authorized(header string) bool {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(digest[:], integration.tokenDigest[:]) == 1
}
