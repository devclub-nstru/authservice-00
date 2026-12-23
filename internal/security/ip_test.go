package security

import (
	"net"
	"testing"
)

func TestIsRestrictedIP_BlocksSpecialPurposeRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.100.100.200",
		"0.0.0.1",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::1",
		"100::1",
		"2001:db8::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !IsRestrictedIP(ip) {
			t.Errorf("expected IsRestrictedIP(%s) == true, got false", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if IsRestrictedIP(ip) {
			t.Errorf("expected IsRestrictedIP(%s) == false, got true", s)
		}
	}
}
