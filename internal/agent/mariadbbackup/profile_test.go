package mariadbbackup

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestManualMariaDBLocalProfileScope(t *testing.T) {
	const sha = "f0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde"
	const input = "opshub-mariadb-manual-v1\nbinary=/usr/bin/mariadb-dump\nsha256=" + sha +
		"\nport=3306\ndatabase=one_test_db\narchive_dir=/var/lib/opshub/manual-backups\n"
	p, ok := parseProfile([]byte(input))
	if !ok || p.endpoint.String() != "127.0.0.1:3306" || p.database != "one_test_db" || p.binary != "/usr/bin/mariadb-dump" ||
		p.archiveRoot != "/var/lib/opshub/manual-backups" {
		t.Fatal("exact manual profile rejected")
	}
	for _, tc := range []struct{ old, new string }{
		{"manual-v1", "manual-v2"},
		{"3306", "03306"},
		{"3306", "0"},
		{"3306", "65536"},
		{"3306", "127.0.0.1:3306"},
		{"one_test_db", "--all-databases"},
		{"one_test_db", "one,test"},
		{"one_test_db", "one\npassword=forbidden"},
		{"one_test_db", "one_test_db\nport=3306"},
		{sha, strings.ToUpper(sha)},
		{sha, strings.Repeat("0", 64)},
		{"/usr/bin/mariadb-dump", "/usr/bin/mysqldump"},
		{"/usr/bin/mariadb-dump", "mariadb-dump"},
		{"/var/lib/opshub/manual-backups", "/"},
		{"/var/lib/opshub/manual-backups", "/var/lib/opshub/../backups"},
		{"/var/lib/opshub/manual-backups", "/var/lib//opshub/backups"},
		{"backups\n", "backups\r\n"},
		{"backups\n", "backups"},
	} {
		if _, ok := parseProfile([]byte(strings.Replace(input, tc.old, tc.new, 1))); ok {
			t.Error("accepted ambiguous or out-of-scope manual profile")
		}
	}
}

func TestManualMariaDBBinaryExactHash(t *testing.T) {
	frozen := []byte("\x7fELFsynthetic signature only; no execution")
	other := bytes.Clone(frozen)
	other[len(other)-1] ^= 1
	sum := sha256.Sum256(frozen)
	if !verifyBinary(bytes.NewReader(frozen), int64(len(frozen)), sum) {
		t.Fatal("expected content not recognized")
	}
	for _, tc := range []struct {
		raw []byte
		n   int64
	}{
		{other, int64(len(other))},
		{frozen, int64(len(frozen) - 1)},
		{frozen, int64(len(frozen) + 1)},
		{frozen, maxBinaryBytes + 1},
		{[]byte("#!/bin/sh"), 9},
	} {
		if verifyBinary(bytes.NewReader(tc.raw), tc.n, sum) {
			t.Fatal("unexpected content recognized")
		}
	}
}

func TestManualMariaDBProducerAdministratorV2Scope(t *testing.T) {
	const base = "opshub-mariadb-manual-v2\nbinary=/usr/bin/mariadb-dump\nsha256=f0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\nport=3306\ndatabase=one_test_db\narchive_dir=/var/lib/opshub/manual-backups\n"
	const opts = "username=readonly_fixture\ntls_ca=/etc/opshub/manually-provisioned-ca.pem\n"
	if p, ok := parseProfile([]byte(base + opts)); !ok || p.username != "readonly_fixture" || p.tlsCA != "/etc/opshub/manually-provisioned-ca.pem" {
		t.Fatal("administrator profile rejected")
	}
	for _, untrusted := range []string{
		base, base + opts + "host=127.0.0.2\n", base + opts + "password=forbidden\n",
		strings.Replace(base, "one_test_db", "MYSQL", 1) + opts,
		base + strings.Replace(opts, "readonly_fixture", "ROOT", 1),
		base + strings.Replace(opts, "/etc/opshub/manually-provisioned-ca.pem", "./inherited-ca", 1),
		strings.Replace(base, "manual-v2", "manual-v1", 1) + opts,
	} {
		if _, good := parseProfile([]byte(untrusted)); good {
			t.Fatal("untrusted producer inputs accepted")
		}
	}
}
