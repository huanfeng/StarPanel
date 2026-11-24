// Package firewall scopes optional Linux INPUT rules to individual listeners.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	commentPrefix = "nat-traverse-"
	lockWait      = "2"
	commandLimit  = 4 * time.Second
)

type operations struct {
	run  func(context.Context, ...string) (string, error)
	lock func(string) (func(), error)
}

// Rule holds an INPUT rule and the exclusive lock for its configured ID.
type Rule struct {
	ops     operations
	args    []string
	release func()
	once    sync.Once
	err     error
}

// Open permits one concrete IPv4 listener in Linux iptables INPUT. The rule ID
// must match the persisted rule's 24 lowercase hexadecimal characters.
func Open(ctx context.Context, endpoint netip.AddrPort, protocol, id string) (*Rule, error) {
	if !validListener(endpoint, protocol) {
		return nil, errors.New("firewall requires a concrete IPv4 TCP or UDP listener and nonzero port")
	}
	if len(id) != 24 || strings.ContainsFunc(id, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'f')
	}) {
		return nil, errors.New("firewall rule ID must be 24 lowercase hexadecimal characters")
	}

	ops, err := platformOps()
	if err != nil {
		return nil, err
	}
	return open(ctx, ops, endpoint, protocol, id)
}

func open(ctx context.Context, ops operations, endpoint netip.AddrPort, protocol, id string) (*Rule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := ops.lock(id)
	if err != nil {
		return nil, err
	}
	comment := commentPrefix + id
	rule := &Rule{ops: ops, args: ruleArgs(endpoint, protocol, comment), release: release}

	rules, err := ops.command(ctx, "-S", "INPUT")
	if err != nil {
		release()
		return nil, fmt.Errorf("list firewall rules: %w", err)
	}
	for line := range strings.SplitSeq(rules, "\n") {
		stale := ownedArgs(line, comment)
		if stale == nil {
			continue
		}
		if err := ops.remove(ctx, stale); err != nil {
			release()
			return nil, fmt.Errorf("remove stale firewall rule: %w", err)
		}
	}

	_, err = ops.command(ctx, append([]string{"-I", "INPUT", "1"}, rule.args...)...)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("insert firewall rule: %w", err), rule.Close())
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, rule.Close())
	}
	return rule, nil
}

// Close removes the exact rule owned by this handle and releases its lock.
func (r *Rule) Close() error {
	r.once.Do(func() {
		defer r.release()
		r.err = r.ops.remove(context.Background(), r.args)
	})
	return r.err
}

func (o operations) command(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandLimit)
	defer cancel()
	return o.run(ctx, append([]string{"-w", lockWait}, args...)...)
}

func (o operations) remove(ctx context.Context, args []string) error {
	_, err := o.command(ctx, append([]string{"-D", "INPUT"}, args...)...)
	if err == nil {
		return nil
	}
	// An external firewall reload may have already removed the rule.
	rules, listErr := o.command(ctx, "-S", "INPUT")
	if listErr != nil {
		return fmt.Errorf("remove firewall rule: %w", err)
	}
	for line := range strings.SplitSeq(rules, "\n") {
		owned := ownedArgs(line, args[len(args)-3])
		if slices.Equal(owned, args) {
			return fmt.Errorf("remove firewall rule: %w", err)
		}
	}
	return nil
}

func validListener(endpoint netip.AddrPort, protocol string) bool {
	ip := endpoint.Addr()
	return ip.Is4() && (ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) &&
		endpoint.Port() != 0 && (protocol == "tcp" || protocol == "udp")
}

func ruleArgs(endpoint netip.AddrPort, protocol, comment string) []string {
	return []string{"-d", endpoint.Addr().String() + "/32", "-p", protocol, "-m", protocol,
		"--dport", strconv.Itoa(int(endpoint.Port())), "-m", "comment", "--comment", comment, "-j", "ACCEPT"}
}

// iptables -S prints rule specifications in iptables-save order. Only this
// package's full rule shape with the exact scoped marker counts as owned.
func ownedArgs(line, comment string) []string {
	fields := strings.Fields(line)
	if len(fields) != 16 || fields[0] != "-A" || fields[1] != "INPUT" ||
		fields[2] != "-d" || fields[4] != "-p" || fields[6] != "-m" || fields[7] != fields[5] ||
		fields[8] != "--dport" || fields[10] != "-m" || fields[11] != "comment" ||
		fields[12] != "--comment" || (fields[13] != comment && fields[13] != strconv.Quote(comment)) ||
		fields[14] != "-j" || fields[15] != "ACCEPT" {
		return nil
	}
	prefix, err := netip.ParsePrefix(fields[3])
	if err != nil || prefix.Bits() != 32 {
		return nil
	}
	port, err := strconv.ParseUint(fields[9], 10, 16)
	endpoint := netip.AddrPortFrom(prefix.Addr(), uint16(port))
	if err != nil || !validListener(endpoint, fields[5]) {
		return nil
	}
	return ruleArgs(endpoint, fields[5], comment)
}
