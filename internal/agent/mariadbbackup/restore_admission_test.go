package mariadbbackup

import (
	"strings"
	"testing"
)

func syntheticRestorePolicy() string {
	return "opshub-mariadb-restore-admission-v1\nsource_scope=" + strings.Repeat("a", 64) +
		"\nbinary=/trusted/bin/mariadb\nbinary_sha256=" + strings.Repeat("b", 64) +
		"\nport=3327\ndatabase=source_name\nusername=import_only\ntls_ca=/trusted/certs/target.pem\ntls_ca_der_sha256=" +
		strings.Repeat("c", 64) + "\n"
}

func TestMariaDBRestorePolicyRequiresCanonicalScopedInputs(t *testing.T) {
	valid := syntheticRestorePolicy()
	p, ok := parseRestoreProfile([]byte(valid))
	if !ok || p.endpoint.String() != "127.0.0.1:3327" || p.database != "source_name" ||
		p.sourceScope != strings.Repeat("a", 64) {
		t.Fatal("named-format policy did not bind exact fixed inputs")
	}
	for _, bad := range []string{
		strings.TrimSuffix(valid, "\n"), valid + "debug=true\n",
		strings.Replace(valid, "port=3327", "port=03327", 1),
		strings.Replace(valid, "port=3327", "port=65536", 1),
		strings.Replace(valid, "port=3327", "endpoint=192.0.2.1:3327", 1),
		strings.Replace(valid, "port=3327", "port=3327\nport=3328", 1),
		strings.Replace(valid, "database=source_name", "database=source-name", 1),
		strings.Replace(valid, "username=import_only", "username=Root", 1),
		strings.Replace(valid, "/bin/mariadb", "/bin/mariadb-dump", 1),
		strings.Replace(valid, "/bin/mariadb", "/bin/../bin/mariadb", 1),
		strings.Replace(valid, strings.Repeat("b", 64), strings.Repeat("B", 64), 1),
		strings.Replace(valid, strings.Repeat("c", 64), strings.Repeat("0", 64), 1),
	} {
		if _, ok := parseRestoreProfile([]byte(bad)); ok {
			t.Fatal("ambiguous or unsupported admission policy accepted")
		}
	}
	sourceRaw := strings.Replace(validFixturesForRestore, "/source/bin/mariadb-dump", "/trusted/bin/mariadb-dump", 1)
	source, ok := parseProfile([]byte(sourceRaw))
	if !ok || !restorePolicyMatchesSource(p, source) {
		t.Fatal("fixture must have same DB name and distinct declared port, user and CA")
	}
	for _, edit := range []func(*restoreProfile){
		func(p *restoreProfile) { p.database = "same_server_other_schema" },
		func(p *restoreProfile) { p.database = "SOURCE_NAME" },
		func(p *restoreProfile) { p.endpoint = source.endpoint },
		func(p *restoreProfile) { p.username = strings.ToUpper(source.username) },
		func(p *restoreProfile) { p.tlsCA = source.tlsCA },
	} {
		bad := p
		edit(&bad)
		if restorePolicyMatchesSource(bad, source) {
			t.Fatal("unsupported source-to-target relationship accepted")
		}
	}
}

const validFixturesForRestore = "opshub-mariadb-manual-v2\nbinary=/source/bin/mariadb-dump\n" +
	"sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nport=3326\ndatabase=source_name\n" +
	"archive_dir=/fixture/archive\nusername=dump_only\ntls_ca=/trusted/certs/source.pem\n"

func TestMariaDBPinnedRestoreRejectsDowngradeAndUnqualifiedClient(t *testing.T) {
	raw := syntheticRestorePolicy()
	legacy, _ := parseRestoreProfile([]byte(raw))
	old, _ := parseProfile([]byte(validFixturesForRestore))
	source, _ := parseProfile([]byte(pinnedFixtureProfile()))
	source.tlsCA = "/trusted/certs/source-ca.pem"
	targetRaw := strings.Replace(raw, "admission-v1", "admission-v2", 1)
	targetRaw = strings.Replace(targetRaw, strings.Repeat("b", 64), qualifiedRestoreClientSHA256, 1)
	targetRaw += "tls_server_leaf=/trusted/certs/target-server.pem\ntls_server_der_sha256=" + strings.Repeat("e", 64) + "\n"
	target, ok := parseRestoreProfile([]byte(targetRaw))
	if !ok || !restorePolicyMatchesSource(target, source) || !restoreClientQualified(target, "linux", "amd64") {
		t.Fatal("valid pinned offline policy not admitted")
	}
	if !restorePolicyMatchesSource(legacy, old) || restorePolicyMatchesSource(legacy, source) ||
		restorePolicyMatchesSource(target, old) || restoreClientQualified(target, "linux", "arm64") {
		t.Fatal("legacy downgrade, upgrade without evidence, or untested client platform admitted")
	}
	wrongClient := target
	wrongClient.binaryHash[0] ^= 1
	if restoreClientQualified(wrongClient, "linux", "amd64") {
		t.Fatal("an arbitrary expected client digest qualified")
	}
	sameLeaf := target
	sameLeaf.serverHash = source.serverHash
	if restorePolicyMatchesSource(sameLeaf, source) {
		t.Fatal("the exact source leaf admitted as a target pin")
	}
	for _, malformed := range []string{
		strings.Replace(targetRaw, "target-server.pem", "target.pem", 1),
		strings.Replace(targetRaw, strings.Repeat("e", 64), strings.Repeat("E", 64), 1),
		strings.Replace(targetRaw, "tls_server_der_sha256=", "unrecognized=", 1),
	} {
		if _, ok := parseRestoreProfile([]byte(malformed)); ok {
			t.Fatal("invalid or ambiguous target pin parsed")
		}
	}
}
