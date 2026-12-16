package udpmap

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"easypanel/internal/traffic"
)

func TestForwardingCountsTrafficAndSessions(t *testing.T) {
	backend := localUDP(t)
	go echoUDP(backend, make(chan netip.AddrPort, 8))
	counters := new(traffic.Counters)
	mapper, err := Start(t.Context(), Config{
		Listen: "127.0.0.1:0", Target: backend.LocalAddr().String(), Interval: time.Hour,
		ForwardOnly: true, Traffic: counters,
	}, recordReports(make(chan Report, 8)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mapper.Close)
	address := mapper.Addr().(*net.UDPAddr).AddrPort()
	roundTrip(t, localUDP(t), address, []byte("hello"))
	roundTrip(t, localUDP(t), address, []byte("world!"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		s := counters.Snapshot()
		if s.BytesIn == 11 && s.BytesOut == 11 && s.Active == 2 && s.Total == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("snapshot %+v", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mapper.Close()
	if s := counters.Snapshot(); s.Active != 0 {
		t.Fatalf("sessions still active after close: %+v", s)
	}
}
