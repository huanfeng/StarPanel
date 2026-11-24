//go:build !linux

package firewall

import "errors"

func platformOps() (operations, error) {
	return operations{}, errors.New("automatic firewall setup requires Linux iptables")
}
