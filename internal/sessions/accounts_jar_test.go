package sessions

import (
	"fmt"
	"testing"
	"time"
)

func TestAccountsJarSignParseAndRotation(t *testing.T) {
	oldSecret := "0123456789abcdef0123456789abcdef"
	newSecret := "fedcba9876543210fedcba9876543210"

	krOld, err := NewKeyRing(oldSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing old: %v", err)
	}
	krRotated, err := NewKeyRing(newSecret, []string{oldSecret})
	if err != nil {
		t.Fatalf("NewKeyRing rotated: %v", err)
	}

	name := "Alice"
	entries := []AccountJarEntry{
		{UserID: "u1", SessionID: "s1", Email: "alice@example.com", Name: &name, AuthMethod: "google"},
	}

	token, err := SignAccountsJar(krOld, "device-1", entries, time.Hour)
	if err != nil {
		t.Fatalf("SignAccountsJar: %v", err)
	}

	// Valid parse with original keyring
	parsed, err := ParseAccountsJar(krOld, token, "device-1")
	if err != nil {
		t.Fatalf("ParseAccountsJar: %v", err)
	}
	if len(parsed) != 1 || parsed[0].UserID != "u1" || parsed[0].SessionID != "s1" || parsed[0].AuthMethod != "google" {
		t.Fatalf("unexpected parsed entries: %+v", parsed)
	}

	// Valid parse after zero-downtime key rotation
	parsedRotated, err := ParseAccountsJar(krRotated, token, "device-1")
	if err != nil {
		t.Fatalf("ParseAccountsJar rotated: %v", err)
	}
	if len(parsedRotated) != 1 || parsedRotated[0].Email != "alice@example.com" {
		t.Fatalf("unexpected rotated entries: %+v", parsedRotated)
	}

	// Device mismatch must fail
	if _, err := ParseAccountsJar(krOld, token, "device-other"); err != ErrDeviceMismatch {
		t.Fatalf("expected ErrDeviceMismatch, got %v", err)
	}

	// Tampered token must fail
	if _, err := ParseAccountsJar(krOld, token+"x", "device-1"); err == nil {
		t.Fatalf("expected tampered token to fail")
	}
}

func TestAccountsJarUpsertCapAndRemove(t *testing.T) {
	var entries []AccountJarEntry
	for i := 1; i <= 7; i++ {
		entries = UpsertJarEntry(entries, AccountJarEntry{
			UserID:    fmt.Sprintf("u%d", i),
			SessionID: fmt.Sprintf("s%d", i),
			Email:     fmt.Sprintf("user%d@example.com", i),
		})
	}
	if len(entries) != MaxBrowserAccounts {
		t.Fatalf("expected cap %d, got %d", MaxBrowserAccounts, len(entries))
	}
	// Most recent entry should be at index 0
	if entries[0].UserID != "u7" {
		t.Fatalf("expected u7 at front, got %s", entries[0].UserID)
	}

	// Upserting an existing user moves it to front without duplicates and preserves AuthMethod when omitted
	entries = UpsertJarEntry(entries, AccountJarEntry{
		UserID:     "u5",
		SessionID:  "s5-oauth",
		Email:      "user5@example.com",
		AuthMethod: "github",
	})
	entries = UpsertJarEntry(entries, AccountJarEntry{
		UserID:    "u5",
		SessionID: "s5-new",
		Email:     "user5@example.com",
	})
	if len(entries) != MaxBrowserAccounts || entries[0].UserID != "u5" || entries[0].SessionID != "s5-new" || entries[0].AuthMethod != "github" {
		t.Fatalf("unexpected entries after re-upsert: %+v", entries)
	}

	// Removing an account deletes only that user
	entries = RemoveJarEntry(entries, "u5")
	if len(entries) != MaxBrowserAccounts-1 {
		t.Fatalf("expected %d entries after remove, got %d", MaxBrowserAccounts-1, len(entries))
	}
	for _, e := range entries {
		if e.UserID == "u5" {
			t.Fatalf("u5 should have been removed")
		}
	}
}
