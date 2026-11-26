package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"opshub/internal/modules/hostops/domain"
)

type fakeUFWExecutor struct {
	active        bool
	addedLines    []string
	activeStatus  string
	calls         []string
}

func (f *fakeUFWExecutor) Exec(_ context.Context, _ string, argv []string, _ []byte, _ uint32) (*domain.ExecOutput, error) {
	cmd := strings.Join(argv, " ")
	f.calls = append(f.calls, cmd)

	if len(argv) >= 3 && argv[0] == "ufw" && argv[1] == "status" && argv[2] == "verbose" {
		if !f.active {
			return &domain.ExecOutput{ExitCode: 0, Stdout: []byte("Status: inactive\n")}, nil
		}
		return &domain.ExecOutput{ExitCode: 0, Stdout: []byte(f.activeStatus)}, nil
	}
	if len(argv) >= 3 && argv[0] == "ufw" && argv[1] == "show" && argv[2] == "added" {
		var b strings.Builder
		b.WriteString("Added user rules (see 'ufw status' for running firewall):\n")
		if len(f.addedLines) == 0 {
			b.WriteString("(None)\n")
		} else {
			for _, line := range f.addedLines {
				b.WriteString(line)
				b.WriteByte('\n')
			}
		}
		return &domain.ExecOutput{ExitCode: 0, Stdout: []byte(b.String())}, nil
	}
	if len(argv) >= 2 && argv[0] == "ufw" && argv[1] == "allow" {
		// Simulate UFW persisting a short-form added rule (`ufw allow 18080/tcp comment '...'`).
		port := ""
		proto := ""
		comment := ""
		for i := 2; i < len(argv); i++ {
			switch argv[i] {
			case "port":
				if i+1 < len(argv) {
					port = argv[i+1]
				}
			case "proto":
				if i+1 < len(argv) {
					proto = argv[i+1]
				}
			case "comment":
				if i+1 < len(argv) {
					comment = argv[i+1]
				}
			}
		}
		line := "ufw allow " + port + "/" + proto
		if comment != "" {
			line += " comment '" + comment + "'"
		}
		f.addedLines = append(f.addedLines, line)
		return &domain.ExecOutput{ExitCode: 0, Stdout: []byte("Rules updated\n")}, nil
	}
	if len(argv) >= 3 && argv[0] == "ufw" && argv[1] == "--force" && argv[2] == "delete" {
		spec := strings.Join(argv[3:], " ")
		next := make([]string, 0, len(f.addedLines))
		deleted := false
		for _, line := range f.addedLines {
			withoutComment := strings.Split(line, " comment ")[0]
			if strings.TrimPrefix(withoutComment, "ufw ") == spec {
				deleted = true
				continue
			}
			next = append(next, line)
		}
		f.addedLines = next
		if !deleted {
			return &domain.ExecOutput{ExitCode: 0, Stdout: []byte("Could not delete non-existent rule\n")}, nil
		}
		return &domain.ExecOutput{ExitCode: 0, Stdout: []byte("Rule deleted\n")}, nil
	}
	return &domain.ExecOutput{ExitCode: 1, Stderr: []byte("unexpected command: " + cmd)}, nil
}

func (f *fakeUFWExecutor) ReadFile(_ context.Context, _, path string, _ int64) ([]byte, error) {
	if path == "/etc/ssh/sshd_config" {
		return []byte("Port 22\n"), nil
	}
	return nil, domain.ErrNotFound
}

func (f *fakeUFWExecutor) FileOp(_ context.Context, _, _ string, _ any, _ any, _ uint32) error {
	return nil
}

func TestUFWInactiveShowsAddedRulesAndSupportsDelete(t *testing.T) {
	exec := &fakeUFWExecutor{active: false}
	svc := NewService(Config{
		LockoutTokenSecret: []byte("0123456789abcdef0123456789abcdef"),
		LockoutTokenTTL:    2 * time.Minute,
		PanelPorts:         []uint32{8443},
	}, exec, nil, nil)

	ctx := context.Background()
	actor := domain.Actor{OrgID: "default", ActorID: "1", Username: "admin"}

	// Initial inactive state has 0 rules.
	st0, err := svc.GetFirewall(ctx, "srv-1")
	if err != nil {
		t.Fatalf("GetFirewall initial: %v", err)
	}
	if st0.Backend != domain.FirewallBackendUFW || st0.Enabled || len(st0.Rules) != 0 {
		t.Fatalf("unexpected initial state: %+v", st0)
	}

	// Add 18080/tcp while UFW is inactive: MUST appear in returned rules via `ufw show added`.
	st1, err := svc.AddFirewallRule(ctx, actor, "srv-1", domain.AddFirewallRuleRequest{
		Direction:           "in",
		Action:              "allow",
		Protocol:            "tcp",
		PortSpec:            "18080",
		SourceCIDR:          "0.0.0.0/0",
		Comment:             "opshub-qa-temp",
		ExpectedRulesetHash: st0.RulesetHash,
	})
	if err != nil {
		t.Fatalf("AddFirewallRule while inactive: %v", err)
	}
	if st1.Enabled || len(st1.Rules) != 1 {
		t.Fatalf("expected 1 visible rule while UFW inactive, got enabled=%v rules=%+v", st1.Enabled, st1.Rules)
	}
	if st1.Rules[0].PortSpec != "18080" || st1.Rules[0].Protocol != "tcp" || st1.Rules[0].Comment != "opshub-qa-temp" {
		t.Fatalf("unexpected inactive added rule: %+v", st1.Rules[0])
	}

	// Delete the rule while UFW is still inactive: MUST succeed and leave 0 rules.
	st2, err := svc.DeleteFirewallRule(ctx, actor, "srv-1", domain.DeleteFirewallRuleRequest{
		RuleID:              st1.Rules[0].ID,
		ExpectedRulesetHash: st1.RulesetHash,
	})
	if err != nil {
		t.Fatalf("DeleteFirewallRule while inactive: %v", err)
	}
	if len(st2.Rules) != 0 {
		t.Fatalf("expected 0 rules after deleting inactive rule, got %+v", st2.Rules)
	}
}

func TestUFWActivePreservesStatusVerboseWithoutShowAdded(t *testing.T) {
	exec := &fakeUFWExecutor{
		active: true,
		activeStatus: `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere                   # opshub-ssh-guard
`,
	}
	svc := NewService(Config{
		LockoutTokenSecret: []byte("0123456789abcdef0123456789abcdef"),
		LockoutTokenTTL:    2 * time.Minute,
	}, exec, nil, nil)

	st, err := svc.GetFirewall(context.Background(), "srv-1")
	if err != nil {
		t.Fatalf("GetFirewall active: %v", err)
	}
	if !st.Enabled || len(st.Rules) != 1 || st.Rules[0].PortSpec != "22" {
		t.Fatalf("unexpected active state: %+v", st)
	}
	for _, c := range exec.calls {
		if strings.Contains(c, "ufw show added") {
			t.Fatalf("active UFW must not invoke `ufw show added`, calls=%v", exec.calls)
		}
	}
}
