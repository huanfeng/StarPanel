// Package ipregion maps public IPv4 and IPv6 addresses to country or region
// codes using the bundled DB-IP Country Lite database.
package ipregion

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

const Version = "2026-11"

//go:embed dbip-country-lite-2026-11.csv.gz
var countryData string

type ipv4Range struct {
	first, last uint32
	country     uint16
}

type ipv6Range struct {
	first, last [16]byte
	country     uint16
}

type database struct {
	ipv4 []ipv4Range
	ipv6 []ipv6Range
}

var load = sync.OnceValue(func() *database {
	db, err := readDatabase(strings.NewReader(countryData))
	if err != nil {
		log.Printf("Load bundled DB-IP Country Lite %s: %v", Version, err)
	}
	return db
})

// Lookup returns the country or region code for addr, or an empty string if
// the address is non-public or absent from the database. It uses no network.
func Lookup(addr netip.Addr) string {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return ""
	}
	for _, special := range nonPublic {
		if special.Contains(addr) {
			return ""
		}
	}
	db := load()
	if db == nil {
		return ""
	}
	code := db.lookup(addr)
	if code == 0 {
		return ""
	}
	return string([]byte{byte(code >> 8), byte(code)})
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

func (d *database) lookup(addr netip.Addr) uint16 {
	if addr.Is4() {
		ip := ipv4Number(addr)
		i := sort.Search(len(d.ipv4), func(i int) bool { return d.ipv4[i].last >= ip })
		if i < len(d.ipv4) && d.ipv4[i].first <= ip {
			return d.ipv4[i].country
		}
		return 0
	}
	ip := addr.As16()
	i := sort.Search(len(d.ipv6), func(i int) bool { return bytes.Compare(d.ipv6[i].last[:], ip[:]) >= 0 })
	if i < len(d.ipv6) && bytes.Compare(d.ipv6[i].first[:], ip[:]) <= 0 {
		return d.ipv6[i].country
	}
	return 0
}

func ipv4Number(addr netip.Addr) uint32 {
	value := addr.As4()
	return binary.BigEndian.Uint32(value[:])
}

func readDatabase(source io.Reader) (*database, error) {
	gz, err := gzip.NewReader(source)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	const maxCSVSize = 64 << 20
	bounded := &io.LimitedReader{R: gz, N: maxCSVSize + 1}
	csvReader := csv.NewReader(bounded)
	csvReader.FieldsPerRecord = 3
	csvReader.ReuseRecord = true
	var db database
	var previous4, previous6 netip.Addr
	for {
		row, err := csvReader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		first, firstErr := netip.ParseAddr(row[0])
		last, lastErr := netip.ParseAddr(row[1])
		if firstErr != nil || lastErr != nil || first.Is4() != last.Is4() || first.Compare(last) > 0 {
			return nil, fmt.Errorf("invalid IP range at byte %d", csvReader.InputOffset())
		}
		code := countryCode(row[2])
		previous := &previous6
		if first.Is4() {
			previous = &previous4
		}
		if first.Compare(*previous) <= 0 {
			return nil, fmt.Errorf("overlapping IP ranges at byte %d", csvReader.InputOffset())
		}
		*previous = last
		if code == 0 {
			continue
		}
		if first.Is4() {
			db.ipv4 = append(db.ipv4, ipv4Range{ipv4Number(first), ipv4Number(last), code})
		} else {
			db.ipv6 = append(db.ipv6, ipv6Range{first.As16(), last.As16(), code})
		}
	}
	if bounded.N == 0 || len(db.ipv4) == 0 || len(db.ipv6) == 0 {
		return nil, errors.New("DB-IP database exceeds the size limit or lacks IPv4 or IPv6 ranges")
	}
	return &db, nil
}

func countryCode(value string) uint16 {
	if len(value) != 2 || value == "ZZ" || value[0] < 'A' || value[0] > 'Z' || value[1] < 'A' || value[1] > 'Z' {
		return 0
	}
	return uint16(value[0])<<8 | uint16(value[1])
}
