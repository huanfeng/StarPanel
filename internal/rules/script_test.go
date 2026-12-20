package rules

import (
	"net/netip"
	"runtime"
	"strings"
	"testing"
)

func TestRunScriptPassesAddressAndEnvironment(t *testing.T) {
	rule := Rule{ID: "r1", Name: "it's mine", Protocol: "tcp"}
	mapped := netip.MustParseAddrPort("198.51.100.7:40123")
	rule.Script = "echo #{address} $STARPANEL_PORT $STARPANEL_RULE_NAME"
	if runtime.GOOS == "windows" {
		rule.Script = "echo #{address} %STARPANEL_PORT% %STARPANEL_RULE_NAME%"
	}
	output, err := runScript(t.Context(), rule, mapped, "192.168.1.10:18080")
	if err != nil {
		t.Fatalf("script failed: %v, output %q", err, output)
	}
	if !strings.Contains(output, "198.51.100.7:40123 40123 it's mine") {
		t.Fatalf("output = %q", output)
	}
	rule.Script = "exit 3"
	if _, err := runScript(t.Context(), rule, mapped, ""); err == nil {
		t.Fatal("non-zero exit was reported as success")
	}
}

func TestScriptStateOnlyChangesOnNewAddress(t *testing.T) {
	var s scriptState
	a := netip.MustParseAddrPort("198.51.100.7:1000")
	b := netip.MustParseAddrPort("198.51.100.7:1001")
	if !s.changed(a) || s.changed(a) || !s.changed(b) {
		t.Fatal("script should run once per new address")
	}
	s.reset()
	if !s.changed(b) {
		t.Fatal("reset should allow a retry")
	}
}

func TestScriptValidation(t *testing.T) {
	base := Rule{Name: "s", Protocol: "tcp", Listen: "192.168.1.10:0", Target: "127.0.0.1:80"}
	ok := base
	ok.Script = "  echo hi\r\n"
	if err := ok.normalize(); err != nil || ok.Script != "echo hi" {
		t.Fatalf("script = %q, err = %v", ok.Script, err)
	}
	long := base
	long.Script = strings.Repeat("x", MaxScriptBytes+1)
	if err := long.normalize(); err == nil {
		t.Fatal("accepted an oversized script")
	}
	forward := base
	forward.Mode, forward.Script = "forward", "echo hi"
	if err := forward.normalize(); err == nil {
		t.Fatal("accepted a script on a forward rule")
	}
	if got := trimOutput(strings.Repeat("中", 600)); !strings.HasSuffix(got, "…") || len(got) > scriptOutput+len("…") {
		t.Fatalf("trimmed output length %d", len(got))
	}
}
