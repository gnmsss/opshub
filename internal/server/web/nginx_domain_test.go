package web

import (
	"errors"
	"testing"

	"opshub/internal/server/store"
)

func TestValidDomainWildcardValidation(t *testing.T) {
	valid := []string{
		"example.com",
		"sub.example.com",
		"*.example.com",
		"*.api.example.com",
		"127.0.0.1",
		"2001:db8::1",
	}
	for _, d := range valid {
		if !ValidDomain(d) {
			t.Errorf("expected ValidDomain(%q) == true", d)
		}
	}

	invalid := []string{
		"*.com",
		"*.cn",
		"*.local",
		"*.*.example.com",
		"*.",
		"*",
		"-bad.example.com",
		"bad .example.com",
		"bad;example.com",
	}
	for _, d := range invalid {
		if ValidDomain(d) {
			t.Errorf("expected ValidDomain(%q) == false", d)
		}
	}
}

func TestNormalizeRejectsSingleLabelWildcardWithValidationError(t *testing.T) {
	site := &store.Site{
		Domains: []string{"*.com"},
		Type:    "proxy",
		Config:  store.SiteConfig{Upstream: "http://127.0.0.1:8080"},
	}
	err := Normalize(site, nil)
	if err == nil {
		t.Fatal("expected Normalize to reject *.com")
	}
	var verr *ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("expected *ValidationError (422), got %T: %v", err, err)
	}
}
