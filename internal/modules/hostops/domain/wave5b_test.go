package domain

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestPackageParsersAndValidation(t *testing.T) {
	if _, err := ValidatePackageName("openssl"); err != nil {
		t.Fatalf("valid package rejected: %v", err)
	}
	if _, err := ValidatePackageName("libssl3:amd64"); err != nil {
		t.Fatalf("valid arch-qualified package rejected: %v", err)
	}
	for _, bad := range []string{"", "-y", "--force", "nginx;id", "pkg name", "../etc/passwd"} {
		if _, err := ValidatePackageName(bad); err == nil {
			t.Fatalf("expected invalid package %q to be rejected", bad)
		}
	}

	aptOut := `Listing...
openssl/noble-security,noble-updates 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
curl/noble-updates 8.5.0-2ubuntu10.4 amd64 [upgradable from: 8.5.0-2ubuntu10.1]
`
	aptUpdates := ParseAptListUpgradable(aptOut)
	if len(aptUpdates) != 2 {
		t.Fatalf("expected 2 apt updates, got %d", len(aptUpdates))
	}
	if aptUpdates[0].Name != "openssl" || !aptUpdates[0].IsSecurity || aptUpdates[0].CurrentVersion != "3.0.13-0ubuntu3.1" || aptUpdates[0].CandidateVersion != "3.0.13-0ubuntu3.4" {
		t.Fatalf("unexpected apt security update: %+v", aptUpdates[0])
	}
	if aptUpdates[1].Name != "curl" || aptUpdates[1].IsSecurity {
		t.Fatalf("unexpected apt non-security update: %+v", aptUpdates[1])
	}

	dnfCheck := `Last metadata expiration check: 0:12:00 ago.
openssl.x86_64                  1:3.0.7-28.el9        baseos
vim-enhanced.x86_64             2:8.2.2637-20.el9     appstream
`
	dnfSec := `RLSA-2026:1234 Important/Sec. openssl-3.0.7-28.el9.x86_64`
	dnfUpdates := ParseDnfCheckUpdate(dnfCheck, dnfSec)
	if len(dnfUpdates) != 2 || dnfUpdates[0].Name != "openssl" || !dnfUpdates[0].IsSecurity {
		t.Fatalf("unexpected dnf updates: %+v", dnfUpdates)
	}

	apkOut := `Installed:                                Available:
openssl-3.1.4-r5                    < 3.1.6-r0
`
	apkUpdates := ParseApkUpgradable(apkOut)
	if len(apkUpdates) != 1 || apkUpdates[0].Name != "openssl" || apkUpdates[0].CurrentVersion != "3.1.4-r5" || apkUpdates[0].CandidateVersion != "3.1.6-r0" {
		t.Fatalf("unexpected apk updates: %+v", apkUpdates)
	}
}

func TestSSHHardeningParsersAndRender(t *testing.T) {
	raw := `# OpenSSH server config
Port 2222
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
MaxAuthTries 4
`
	cfg := ParseSSHDConfig(raw)
	if cfg.Port != 2222 || cfg.PermitRootLogin != "no" || !cfg.PasswordAuthentication || cfg.MaxAuthTries != 4 {
		t.Fatalf("unexpected parsed sshd_config: %+v", cfg)
	}

	cfg.PasswordAuthentication = false
	cfg.Port = 2200
	rendered := RenderSSHDConfig(raw, cfg, "")
	reparsed := ParseSSHDConfig(rendered)
	if reparsed.Port != 2200 || reparsed.PasswordAuthentication {
		t.Fatalf("reparsed mismatch: %+v\nrendered:\n%s", reparsed, rendered)
	}

	// Authorized key validation
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	keyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " admin@workstation"
	ak, err := ParseAuthorizedKeyLine(keyLine)
	if err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if ak.KeyType != "ssh-ed25519" || ak.Comment != "admin@workstation" || !strings.HasPrefix(ak.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected authorized key: %+v", ak)
	}
	if _, err := ParseAuthorizedKeyLine(keyLine + "\nssh-ed25519 injected"); err == nil {
		t.Fatal("expected newline-injected key to be rejected")
	}
	if _, err := ParseAuthorizedKeyLine("not-a-valid-ssh-key"); err == nil {
		t.Fatal("expected garbage key to be rejected")
	}

	// Login log parser
	logs := `2026-11-26T00:01:02+0800 host sshd[123]: Failed password for invalid user root from 198.51.100.22 port 55210 ssh2
2026-11-26T00:02:05+0800 host sshd[124]: Accepted publickey for ops from 203.0.113.10 port 44100 ssh2`
	events := ParseSSHLoginLogs(logs, 10)
	if len(events) != 2 || events[0].Status != "success" || events[0].User != "ops" || events[1].Status != "failed" || events[1].IP != "198.51.100.22" {
		t.Fatalf("unexpected parsed login events: %+v", events)
	}
}

func TestFail2banValidationAndParsers(t *testing.T) {
	if _, err := ValidateFail2banJailName("sshd"); err != nil {
		t.Fatalf("valid jail rejected: %v", err)
	}
	if _, err := ValidateFail2banJailName("sshd; rm -rf /"); err == nil {
		t.Fatal("malicious jail name should be rejected")
	}
	if ip, err := ValidateFail2banIP("203.0.113.99"); err != nil || ip != "203.0.113.99" {
		t.Fatalf("valid IPv4 rejected: %v", err)
	}
	if ip, err := ValidateFail2banIP("2001:db8::1"); err != nil || ip != "2001:db8::1" {
		t.Fatalf("valid IPv6 rejected: %v", err)
	}
	if _, err := ValidateFail2banIP("1.2.3.4; id"); err == nil {
		t.Fatal("malicious IP should be rejected")
	}

	statusOut := "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n"
	jails := ParseFail2banStatusJails(statusOut)
	if len(jails) != 2 || jails[0] != "sshd" || jails[1] != "nginx-http-auth" {
		t.Fatalf("unexpected jail list: %+v", jails)
	}

	jailStatus := "Status for the jail: sshd\n" +
		"|- Filter\n" +
		"|  |- Currently failed:\t3\n" +
		"|  |- Total failed:\t15\n" +
		"`- Actions\n" +
		"   |- Currently banned:\t2\n" +
		"   |- Total banned:\t5\n" +
		"   `- Banned IP list:\t198.51.100.10 198.51.100.11\n"
	j := ParseFail2banJailStatus("sshd", jailStatus)
	if j.CurrentlyBanned != 2 || len(j.BannedIPs) != 2 || j.BannedIPs[0] != "198.51.100.10" {
		t.Fatalf("unexpected parsed jail status: %+v", j)
	}
}
