package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSystemdUnitNameValidationAndProtection(t *testing.T) {
	valid := []string{
		"nginx.service",
		"php8.3-fpm.service",
		"user@1000.service",
		"my_app:v1.service",
		"00-boot.service",
	}
	for _, u := range valid {
		if err := ValidateUnitName(u); err != nil {
			t.Errorf("ValidateUnitName(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"-flag.service",
		"--root=/etc.service",
		"-H.service",
		"nginx",
		"nginx.socket",
		"nginx.service;id",
		"../etc/passwd.service",
		"a/b.service",
		"foo bar.service",
		".hidden.service",
	}
	for _, u := range invalid {
		if err := ValidateUnitName(u); err == nil {
			t.Errorf("ValidateUnitName(%q) expected error, got nil", u)
		}
	}

	// Protected services reject stop/disable, allow restart/reload.
	for _, u := range []string{"opshub-agent.service", "sshd.service", "ssh.service"} {
		for _, act := range []string{"stop", "disable"} {
			if err := CheckProtectedUnitAction(u, act); !errors.Is(err, ErrForbidden) {
				t.Errorf("CheckProtectedUnitAction(%q, %q) want ErrForbidden, got %v", u, act, err)
			}
		}
		if err := CheckProtectedUnitAction(u, "restart"); err != nil {
			t.Errorf("CheckProtectedUnitAction(%q, restart) unexpected err: %v", u, err)
		}
	}
}

func TestSystemdParsersAndBoundedLogs(t *testing.T) {
	listUnitsOut := `
nginx.service loaded active running A high performance web server
docker.service loaded active running Docker Application Container Engine
failed-job.service loaded failed failed Broken worker
`
	listFilesOut := `
nginx.service enabled
docker.service enabled
stopped-app.service disabled
getty@.service static
`
	units := MergeAndFilterSystemdUnits(
		ParseSystemctlListUnits(listUnitsOut),
		ParseSystemctlListUnitFiles(listFilesOut),
		"",
		"",
	)
	if len(units) != 4 {
		t.Fatalf("expected 4 merged units, got %d: %+v", len(units), units)
	}

	running := MergeAndFilterSystemdUnits(
		ParseSystemctlListUnits(listUnitsOut),
		ParseSystemctlListUnitFiles(listFilesOut),
		"running",
		"web",
	)
	if len(running) != 1 || running[0].Name != "nginx.service" || !running[0].Enabled {
		t.Fatalf("unexpected filtered units: %+v", running)
	}

	// Bounded journal log lines & per-line 16 KiB cap.
	hugeLine := strings.Repeat("L", MaxServiceLogLineBytes+500)
	logs := ParseBoundedJournalLogs("nginx.service", "line1\n"+hugeLine+"\nline3\n", 2)
	if !logs.Truncated || logs.Lines != 2 || !logs.Entries[0].Truncated || len(logs.Entries[0].Line) != MaxServiceLogLineBytes {
		t.Fatalf("expected bounded log truncation, got %+v", logs)
	}
}

func TestProcessAndPortParsersAndKillGuard(t *testing.T) {
	if err := ValidateKillTarget(1, "systemd"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("PID 1 must be forbidden, got %v", err)
	}
	if err := ValidateKillTarget(422, "/usr/local/bin/opshub-agent run"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("opshub-agent must be forbidden, got %v", err)
	}
	if err := ValidateKillTarget(999, "/usr/bin/python3 app.py"); err != nil {
		t.Fatalf("normal process kill should be allowed, got %v", err)
	}

	psOut := `
    1     0 root      0.1  0.4  12000 Ss   /sbin/init
  422     1 root      1.5  0.8  24000 Ssl  /usr/local/bin/opshub-agent run
  888     1 www-data 12.4  2.1  64000 S    nginx: worker process
`
	procs := ParsePSOutput(psOut)
	if len(procs) != 3 || procs[0].PID != 888 || procs[0].RSSBytes != 64000*1024 {
		t.Fatalf("unexpected parsed processes: %+v", procs)
	}

	ssOut := `
tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=888,fd=6))
tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=500,fd=4))
udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:(("systemd-resolve",pid=310,fd=12))
`
	ports := ParseSSOutput(ssOut)
	if len(ports) != 3 || ports[0].Port != 22 || ports[1].Port != 53 || ports[2].Port != 80 || ports[2].Process != "nginx" {
		t.Fatalf("unexpected parsed ss ports: %+v", ports)
	}
}

func TestFirewallParsersUFWFirewalldIPTablesAndRulesetHash(t *testing.T) {
	ufwOut := `
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere                   # SSH access
8000:8080/tcp              ALLOW IN    10.0.0.0/8                 # App range
443/tcp (v6)               ALLOW IN    Anywhere (v6)
`
	en, defIn, defOut, ufwRules := ParseUFWStatus(ufwOut)
	if !en || defIn != "deny" || defOut != "allow" || len(ufwRules) != 3 {
		t.Fatalf("UFW parse mismatch: en=%v in=%s out=%s rules=%+v", en, defIn, defOut, ufwRules)
	}
	if ufwRules[0].PortSpec != "22" || ufwRules[0].Comment != "SSH access" || ufwRules[1].PortSpec != "8000:8080" || ufwRules[1].SourceCIDR != "10.0.0.0/8" {
		t.Fatalf("unexpected UFW rules: %+v", ufwRules)
	}

	// Ruleset hash must be deterministic independent of rule ordering!
	h1 := ComputeRulesetHash("ufw", en, defIn, defOut, ufwRules)
	reversed := []FirewallRule{ufwRules[2], ufwRules[1], ufwRules[0]}
	h2 := ComputeRulesetHash("ufw", en, defIn, defOut, reversed)
	if h1 == "" || h1 != h2 {
		t.Fatalf("ruleset hash must be deterministic across orderings: h1=%s h2=%s", h1, h2)
	}

	fwListAll := `
public (active)
  target: default
  services: ssh http
  ports: 8080/tcp 9000-9010/udp
  rich rules:
	rule family="ipv4" source address="192.168.1.0/24" port port="5432" protocol="tcp" accept
	rule family="ipv4" source address="203.0.113.5/32" port port="22" protocol="tcp" drop
`
	fen, fIn, _, fwRules := ParseFirewalldOutput("running", "public", fwListAll)
	if !fen || fIn != "deny" || len(fwRules) != 6 {
		t.Fatalf("firewalld parse mismatch: en=%v in=%s rules=%+v", fen, fIn, fwRules)
	}

	iptOut := `
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -p tcp --dport 22 -m comment --comment "allow ssh" -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp --dport 8000:8080 -j ACCEPT
-A INPUT -p tcp --dport 3306 -j DROP
COMMIT
`
	ien, iIn, iOut, iptRules := ParseIPTablesSave(iptOut)
	if !ien || iIn != "deny" || iOut != "allow" || len(iptRules) != 3 {
		t.Fatalf("iptables parse mismatch: en=%v in=%s out=%s rules=%+v", ien, iIn, iOut, iptRules)
	}
	if iptRules[0].Comment != "allow ssh" || iptRules[2].Action != "deny" {
		t.Fatalf("unexpected iptables rules: %+v", iptRules)
	}
}

func TestParseUFWShowAddedAndDeleteArgv(t *testing.T) {
	addedOut := `
Added user rules (see 'ufw status' for running firewall):
ufw allow 22/tcp comment 'opshub-ssh-guard'
ufw allow 18080/tcp comment 'opshub-qa-temp'
ufw allow in from 10.0.0.0/8 to any port 8000:8080 proto tcp comment 'App range'
ufw deny in from 192.168.1.5 to any port 3306 proto tcp
ufw reject out to any port 25 proto tcp
ufw allow OpenSSH
ufw route allow in on eth0 out on eth1 to 10.1.0.0/16
`
	rules := ParseUFWShowAdded(addedOut)
	if len(rules) != 6 {
		t.Fatalf("expected 6 parsed added UFW rules (skipping routed rule), got %d: %+v", len(rules), rules)
	}
	if rules[0].PortSpec != "22" || rules[0].Protocol != "tcp" || rules[0].Action != "allow" || rules[0].Comment != "opshub-ssh-guard" {
		t.Fatalf("rule[0] mismatch: %+v", rules[0])
	}
	if rules[1].PortSpec != "18080" || rules[1].Protocol != "tcp" || rules[1].SourceCIDR != "0.0.0.0/0" || rules[1].Comment != "opshub-qa-temp" {
		t.Fatalf("rule[1] mismatch: %+v", rules[1])
	}
	if rules[2].PortSpec != "8000:8080" || rules[2].SourceCIDR != "10.0.0.0/8" || rules[2].Comment != "App range" {
		t.Fatalf("rule[2] mismatch: %+v", rules[2])
	}
	if rules[3].Action != "deny" || rules[3].SourceCIDR != "192.168.1.5/32" || rules[3].PortSpec != "3306" {
		t.Fatalf("rule[3] mismatch: %+v", rules[3])
	}
	if rules[4].Direction != "out" || rules[4].Action != "reject" || rules[4].PortSpec != "25" {
		t.Fatalf("rule[4] mismatch: %+v", rules[4])
	}
	if rules[5].PortSpec != "22" || rules[5].Protocol != "tcp" {
		t.Fatalf("rule[5] OpenSSH mismatch: %+v", rules[5])
	}

	// Empty "(None)" output must produce empty slice.
	if empty := ParseUFWShowAdded("Added user rules (see 'ufw status' for running firewall):\n(None)\n"); len(empty) != 0 {
		t.Fatalf("expected 0 rules for (None), got %+v", empty)
	}

	// Delete argv omits `comment` clause and preserves exact rule spec.
	delArgv := BuildUFWDeleteArgvFromRawSpec(rules[1].RawSpec)
	want := "ufw --force delete allow 18080/tcp"
	if got := strings.Join(delArgv, " "); got != want {
		t.Fatalf("BuildUFWDeleteArgvFromRawSpec = %q, want %q", got, want)
	}
}

func TestSSHDConfigAndLockoutTokenLifecycle(t *testing.T) {
	sshd := `
# Port 9999
Port 2222
PermitRootLogin prohibit-password
Port 22 # primary
`
	ports := ParseSSHDConfigPorts(sshd)
	if len(ports) != 2 || ports[0] != 22 || ports[1] != 2222 {
		t.Fatalf("unexpected sshd ports: %+v", ports)
	}

	mgr := NewLockoutTokenManager([]byte("test-secret-key-32-bytes-minimum"), 2*time.Minute)
	now := time.Unix(1700000000, 0).UTC()
	mgr.SetNowFunc(func() time.Time { return now })

	binding := LockoutTokenBinding{
		OrgID:       "default",
		ActorID:     "1",
		ServerID:    "srv_abc",
		RulesetHash: "hash_1",
		ActionHash:  "act_1",
	}
	tok, exp, err := mgr.Mint(binding)
	if err != nil || !strings.HasPrefix(tok, "l2_") || exp.Sub(now) != 2*time.Minute {
		t.Fatalf("Mint failed: tok=%q exp=%v err=%v", tok, exp, err)
	}

	// Wrong actor fails.
	wrongActor := binding
	wrongActor.ActorID = "2"
	if err := mgr.Consume(tok, wrongActor); err == nil {
		t.Fatal("expected mismatch for wrong actor")
	}
	// Wrong payload hash fails.
	wrongAct := binding
	wrongAct.ActionHash = "act_tampered"
	if err := mgr.Consume(tok, wrongAct); err == nil {
		t.Fatal("expected mismatch for wrong action_hash")
	}

	// Valid consume succeeds ONCE.
	if err := mgr.Consume(tok, binding); err != nil {
		t.Fatalf("expected valid consume to succeed, got %v", err)
	}
	// Replay MUST fail.
	if err := mgr.Consume(tok, binding); err == nil {
		t.Fatal("expected replay of single-use lockout token to fail")
	}

	// Expired token MUST fail.
	tok2, _, err := mgr.Mint(binding)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Minute)
	if err := mgr.Consume(tok2, binding); err == nil {
		t.Fatal("expected expired lockout token to fail")
	}

	// Cross-replica HA stateless verification: Replica A mints, Replica B consumes
	// with the same shared HMAC secret and shared LockoutJTIStore -> succeeds ONCE,
	// replay on either replica MUST fail.
	sharedSecret := []byte("shared-ha-derived-subkey-32-bytes!")
	nowHA := time.Unix(1700001000, 0).UTC()
	sharedJTI := newMemLockoutJTIStore(func() time.Time { return nowHA })
	replicaA := NewLockoutTokenManagerWithStore(sharedSecret, 2*time.Minute, sharedJTI)
	replicaB := NewLockoutTokenManagerWithStore(sharedSecret, 2*time.Minute, sharedJTI)
	replicaA.SetNowFunc(func() time.Time { return nowHA })
	replicaB.SetNowFunc(func() time.Time { return nowHA })

	tokHA, _, err := replicaA.Mint(binding)
	if err != nil {
		t.Fatalf("replicaA.Mint: %v", err)
	}
	if err := replicaB.Consume(tokHA, binding); err != nil {
		t.Fatalf("replicaB cross-replica Consume should succeed: %v", err)
	}
	if err := replicaA.Consume(tokHA, binding); err == nil {
		t.Fatal("replay on replicaA MUST fail after replicaB consumed JTI")
	}
	if err := replicaB.Consume(tokHA, binding); err == nil {
		t.Fatal("replay on replicaB MUST fail after JTI already consumed")
	}
}
