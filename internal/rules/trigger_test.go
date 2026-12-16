package rules

import "testing"

func TestWebhookTriggerDefaultsFollowProbe(t *testing.T) {
	base := Rule{Mode: "stun", Protocol: "udp", WebhookURL: "https://example.com/hook", WebhookMethod: "POST"}
	noProbe := base
	if err := noProbe.normalizeWebhook(); err != nil || noProbe.WebhookTrigger != "mapped" {
		t.Fatalf("rule without probe should default to mapped, got %q %v", noProbe.WebhookTrigger, err)
	}
	withProbe := base
	withProbe.VerifyURL = "https://probe.example.com/"
	if err := withProbe.normalizeWebhook(); err != nil || withProbe.WebhookTrigger != "verified" {
		t.Fatalf("rule with probe should default to verified, got %q %v", withProbe.WebhookTrigger, err)
	}
}
