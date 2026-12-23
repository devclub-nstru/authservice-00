package security

import (
	"net"
	"net/netip"
)

var restrictedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),         // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),     // RFC 6598 CGNAT / Shared Address Space (incl. Alibaba IMDS 100.100.100.200)
	netip.MustParsePrefix("192.0.0.0/24"),      // RFC 6890 IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),      // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),     // RFC 2544 Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),   // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),    // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),       // RFC 1112 Reserved / Future use (includes 255.255.255.255/32)
	netip.MustParsePrefix("64:ff9b::/96"),      // RFC 6052 Well-Known NAT64 prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),    // RFC 8215 Local-Use NAT64 prefix
	netip.MustParsePrefix("100::/64"),          // RFC 6666 Discard-Only
	netip.MustParsePrefix("2001:db8::/32"),     // RFC 3849 Documentation
}

// IsRestrictedIP returns true for any loopback, private, link-local, multicast,
// unspecified, CGNAT, NAT64, or other IANA special-purpose non-global IP address.
func IsRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, p := range restrictedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
