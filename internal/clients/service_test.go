package clients

import "testing"

func TestValidateRedirectURI(t *testing.T) {
	valid := []string{
		"https://app.example.com/callback",
		"http://localhost:3000/callback",
		"http://127.0.0.1:8080/cb",
	}
	for _, u := range valid {
		if err := validateRedirectURI(u); err != nil {
			t.Errorf("expected %q to be valid, got %v", u, err)
		}
	}

	invalid := []string{
		"javascript:alert(1)",
		"http://app.example.com/callback",
		"https://app.example.com/callback#frag",
		"https://user:pass@app.example.com/callback",
		"/relative/path",
	}
	for _, u := range invalid {
		if err := validateRedirectURI(u); err == nil {
			t.Errorf("expected %q to be rejected", u)
		}
	}
}

func TestValidateLogoutURI(t *testing.T) {
	if err := validateLogoutURI("https://app.example.com/backchannel-logout", true); err != nil {
		t.Errorf("expected public https backchannel URI to be valid, got %v", err)
	}

	ssrfTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1/logout",
		"https://10.0.0.5/logout",
		"http://localhost:8080/logout",
		"https://service.internal/logout",
		"javascript:alert(1)",
	}
	for _, u := range ssrfTargets {
		if err := validateLogoutURI(u, true); err == nil {
			t.Errorf("expected backchannel URI %q to be rejected", u)
		}
	}
}

func TestValidateAllowedOrigin(t *testing.T) {
	if err := validateAllowedOrigin("https://app.example.com"); err != nil {
		t.Errorf("expected origin to be valid, got %v", err)
	}
	if err := validateAllowedOrigin("http://localhost:3000"); err != nil {
		t.Errorf("expected localhost origin to be valid, got %v", err)
	}

	invalid := []string{
		"https://app.example.com/path",
		"https://app.example.com?a=1",
		"http://app.example.com",
		"javascript:alert(1)",
	}
	for _, o := range invalid {
		if err := validateAllowedOrigin(o); err == nil {
			t.Errorf("expected origin %q to be rejected", o)
		}
	}
}

func TestValidateAccessMode(t *testing.T) {
	if got, err := validateAccessMode(""); err != nil || got != AccessModeOpen {
		t.Errorf("empty mode: got (%q, %v), want (%q, nil)", got, err, AccessModeOpen)
	}
	if got, err := validateAccessMode("OPEN"); err != nil || got != AccessModeOpen {
		t.Errorf("OPEN mode: got (%q, %v), want (%q, nil)", got, err, AccessModeOpen)
	}
	if got, err := validateAccessMode("restricted"); err != nil || got != AccessModeRestricted {
		t.Errorf("restricted mode: got (%q, %v), want (%q, nil)", got, err, AccessModeRestricted)
	}
	if _, err := validateAccessMode("private"); err == nil {
		t.Errorf("expected invalid access_mode 'private' to fail")
	}
}

func TestNormalizeDomains(t *testing.T) {
	got, err := normalizeDomains([]string{"@DevClub.in", "devclub.in", "sub.example.com"})
	if err != nil {
		t.Fatalf("normalizeDomains failed: %v", err)
	}
	if len(got) != 2 || got[0] != "devclub.in" || got[1] != "sub.example.com" {
		t.Errorf("unexpected normalized domains: %v", got)
	}

	invalid := []string{"", "localhost", "*.example.com", "https://example.com", "bad domain.com", "-bad.com"}
	for _, d := range invalid {
		if _, err := normalizeDomain(d); err == nil {
			t.Errorf("expected domain %q to be rejected", d)
		}
	}
}
