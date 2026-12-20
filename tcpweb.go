package main

import (
	"context"

	"starpanel/internal/publish"
	"starpanel/internal/tcpmap"
)

func (a *webApp) updateTCP(ctx context.Context, report tcpmap.Report) {
	a.mu.Lock()
	a.state.TCP = &report
	if previous := a.state.HTTPS; previous != nil &&
		(report.Error != "" || previous.Address != report.Mapped.Addr().String() || previous.Port != report.Mapped.Port()) {
		a.state.HTTPS = nil
		a.state.TCPWebhook = ""
	}
	a.mu.Unlock()

	if a.cfg.verifyURL == "" {
		return
	}
	var verified *publish.Update
	var failure, message string
	if report.Error != "" {
		failure = "当前未获得可验证的 TCP 映射"
	} else {
		update, err := publish.VerifyMapping(ctx, a.cfg.verifyURL, a.cfg.accessKey, a.cfg.publicHost, report.Mapped)
		if err != nil {
			failure = err.Error()
		} else {
			verified = &update
			if a.cfg.webhook != "" {
				message = a.deliverWithContext(ctx, update, false)
			}
		}
	}
	if verified == nil {
		a.forget("https_endpoint_verified")
	}
	a.mu.Lock()
	a.state.HTTPS = verified
	a.state.HTTPSError = failure
	a.state.TCPWebhook = message
	a.mu.Unlock()
}
