package app

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"opshub/internal/modules/hostops/domain"
)

// GetFirewall detects the active host firewall backend (ufw/firewalld/iptables),
// parses its ruleset, detects protected SSH & panel ports, attaches persisted
// comments, and computes a deterministic SHA-256 ruleset_hash.
func (s *Service) GetFirewall(ctx context.Context, serverID string) (*domain.FirewallStatus, error) {
	sshPorts := s.detectSSHPorts(ctx, serverID)
	panelPorts := append([]uint32(nil), s.panelPorts...)
	protected := domain.MergeProtectedPorts(sshPorts, panelPorts)

	backend, enabled, defIn, defOut, rules, err := s.probeFirewall(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []domain.FirewallRule{}
	}

	// Merge persisted operator notes keyed by canonical rule tuple ID.
	if s.notes != nil && backend != domain.FirewallBackendNone {
		if notesMap, nerr := s.notes.ListFirewallNotes(ctx, serverID, backend); nerr == nil {
			for i := range rules {
				if rules[i].Comment == "" {
					if c, ok := notesMap[rules[i].ID]; ok {
						rules[i].Comment = c
					}
				}
			}
		}
	}

	domain.MarkSSHProtectedRules(rules, sshPorts)
	hash := domain.ComputeRulesetHash(backend, enabled, defIn, defOut, rules)

	return &domain.FirewallStatus{
		Backend:            backend,
		Enabled:            enabled,
		DefaultIncoming:    defIn,
		DefaultOutgoing:    defOut,
		RulesetHash:        hash,
		DetectedSSHPorts:   sshPorts,
		DetectedPanelPorts: panelPorts,
		ProtectedPorts:     protected,
		Rules:              rules,
	}, nil
}

func (s *Service) detectSSHPorts(ctx context.Context, serverID string) []uint32 {
	raw, err := s.exec.ReadFile(ctx, serverID, "/etc/ssh/sshd_config", 256*1024)
	if err != nil {
		return []uint32{22}
	}
	return domain.ParseSSHDConfigPorts(string(raw))
}

func (s *Service) probeFirewall(ctx context.Context, serverID string) (backend string, enabled bool, defIn, defOut string, rules []domain.FirewallRule, err error) {
	// 1. Try UFW
	if res, rerr := s.exec.Exec(ctx, serverID, []string{"ufw", "status", "verbose"}, nil, 15); rerr == nil && res.ExitCode == 0 {
		en, di, do, rl := domain.ParseUFWStatus(string(res.Stdout))
		if !en && len(rl) == 0 {
			if addedRes, aerr := s.exec.Exec(ctx, serverID, []string{"ufw", "show", "added"}, nil, 15); aerr == nil && addedRes.ExitCode == 0 {
				rl = domain.ParseUFWShowAdded(string(addedRes.Stdout))
			} else if aerr != nil && isTransportErr(aerr) {
				return "", false, "", "", nil, aerr
			}
		}
		return domain.FirewallBackendUFW, en, di, do, rl, nil
	} else if rerr != nil && isTransportErr(rerr) {
		return "", false, "", "", nil, rerr
	}

	// 2. Try firewalld
	if stRes, serr := s.exec.Exec(ctx, serverID, []string{"firewall-cmd", "--state"}, nil, 15); serr == nil {
		stateText := strings.TrimSpace(string(stRes.Stdout))
		if stRes.ExitCode == 0 || strings.Contains(strings.ToLower(string(stRes.Stderr)), "not running") || strings.Contains(strings.ToLower(stateText), "running") {
			zone := "public"
			listAll := ""
			if stRes.ExitCode == 0 {
				if zRes, zerr := s.exec.Exec(ctx, serverID, []string{"firewall-cmd", "--get-default-zone"}, nil, 10); zerr == nil && zRes.ExitCode == 0 {
					if z := strings.TrimSpace(string(zRes.Stdout)); z != "" {
						zone = z
					}
				}
				if lRes, lerr := s.exec.Exec(ctx, serverID, []string{"firewall-cmd", "--zone=" + zone, "--list-all"}, nil, 15); lerr == nil && lRes.ExitCode == 0 {
					listAll = string(lRes.Stdout)
				}
			}
			en, di, do, rl := domain.ParseFirewalldOutput(stateText, zone, listAll)
			return domain.FirewallBackendFirewalld, en, di, do, rl, nil
		}
	} else if isTransportErr(serr) {
		return "", false, "", "", nil, serr
	}

	// 3. Try iptables
	if ipRes, ierr := s.exec.Exec(ctx, serverID, []string{"iptables-save", "-t", "filter"}, nil, 15); ierr == nil && ipRes.ExitCode == 0 {
		en, di, do, rl := domain.ParseIPTablesSave(string(ipRes.Stdout))
		return domain.FirewallBackendIPTables, en, di, do, rl, nil
	} else if ierr != nil && isTransportErr(ierr) {
		return "", false, "", "", nil, ierr
	}

	return domain.FirewallBackendNone, false, "allow", "allow", []domain.FirewallRule{}, nil
}

func isTransportErr(err error) bool {
	return err != nil && (err == domain.ErrAgentUnavailable || strings.Contains(err.Error(), "hostops: agent unavailable"))
}

func checkExpectedRulesetHash(expected, current string) error {
	exp := strings.TrimSpace(expected)
	if exp != "" && exp != current {
		return &domain.ConflictError{
			Message: "firewall ruleset changed underneath; refresh and retry with the latest ruleset_hash",
			Details: map[string]any{
				"expected_ruleset_hash": exp,
				"current_ruleset_hash":  current,
			},
		}
	}
	return nil
}

func validateConfirmTarget(confirmTarget, serverID string, affectedPorts []uint32) error {
	ct := strings.TrimSpace(confirmTarget)
	if ct == "" {
		return nil
	}
	if ct == serverID || strings.EqualFold(ct, "CONFIRM") {
		return nil
	}
	for _, p := range affectedPorts {
		if ct == strconv.FormatUint(uint64(p), 10) {
			return nil
		}
	}
	return &domain.ValidationError{
		Message: "confirm_target does not match server ID, affected port, or CONFIRM",
	}
}

// ToggleFirewall enables or disables the host firewall with CAS & L2 anti-lockout confirmation.
func (s *Service) ToggleFirewall(ctx context.Context, actor domain.Actor, serverID string, req domain.ToggleFirewallRequest) (*domain.FirewallStatus, error) {
	status, err := s.GetFirewall(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if status.Backend == domain.FirewallBackendNone {
		return nil, fmt.Errorf("%w: no supported firewall backend (ufw, firewalld, iptables) detected", domain.ErrPreconditionFailed)
	}
	if err := checkExpectedRulesetHash(req.ExpectedRulesetHash, status.RulesetHash); err != nil {
		return nil, err
	}

	actionHash := domain.ComputeActionHash("hostops.firewall.toggle", map[string]any{
		"server_id":          serverID,
		"enabled":            req.Enabled,
		"ensure_ssh_allowed": req.EnsureSSHAllowed,
	})

	isOverride := false
	var affectedPorts []uint32
	if !req.EnsureSSHAllowed {
		var warning string
		affectedPorts, warning = domain.AnalyzeLockoutImpact(*status, "toggle", nil, &req.Enabled)
		if len(affectedPorts) > 0 {
			binding := domain.LockoutTokenBinding{
				OrgID:        actor.OrgID,
				ActorID:      actor.ActorID,
				ServerID:     serverID,
				RulesetHash:  status.RulesetHash,
				ActionHash:   actionHash,
				AffectedPort: affectedPorts,
			}
			if strings.TrimSpace(req.ConfirmToken) == "" {
				tok, exp, merr := s.tokens.Mint(binding)
				if merr != nil {
					return nil, merr
				}
				return nil, &domain.LockoutConfirmRequiredError{
					ConfirmToken:  tok,
					ExpiresAt:     exp.Unix(),
					AffectedPorts: affectedPorts,
					Warning:       warning,
					ActionSummary: fmt.Sprintf("toggle firewall enabled=%v on %s", req.Enabled, serverID),
					RulesetHash:   status.RulesetHash,
				}
			}
			if err := validateConfirmTarget(req.ConfirmTarget, serverID, affectedPorts); err != nil {
				return nil, err
			}
			if err := s.tokens.ConsumeContext(ctx, req.ConfirmToken, binding); err != nil {
				return nil, err
			}
			isOverride = true
		}
	}

	if err := s.evaluateChangeGate(ctx, actor, "hostops.firewall.toggle", "firewall", serverID,
		fmt.Sprintf("set firewall enabled=%v on %s", req.Enabled, serverID), actionHash, map[string]any{
			"server_id":           serverID,
			"backend":             status.Backend,
			"enabled":             req.Enabled,
			"l2_lockout_override": isOverride,
			"affected_ports":      affectedPorts,
		}); err != nil {
		return nil, err
	}

	if isOverride {
		s.recordAudit(ctx, actor, "firewall", "hostops.firewall.lockout_override.toggle", serverID, 200, map[string]any{
			"risk":                "high",
			"l2_lockout_override": true,
			"backend":             status.Backend,
			"enabled":             req.Enabled,
			"affected_ports":      affectedPorts,
			"ruleset_hash":        status.RulesetHash,
		})
	}

	// If ensure_ssh_allowed requested before enabling, ensure protected SSH ports are allowed first.
	if req.Enabled && req.EnsureSSHAllowed {
		for _, port := range status.DetectedSSHPorts {
			r, _ := domain.NormalizeAndValidateRule(domain.FirewallRule{
				Direction:  "in",
				Action:     "allow",
				Protocol:   "tcp",
				PortSpec:   strconv.FormatUint(uint64(port), 10),
				SourceCIDR: "0.0.0.0/0",
				Comment:    "opshub-ssh-guard",
			})
			_ = s.applyFirewallRule(ctx, serverID, status.Backend, "add", r)
		}
	}

	if err := s.execToggleFirewall(ctx, serverID, status.Backend, req.Enabled); err != nil {
		return nil, err
	}
	return s.GetFirewall(ctx, serverID)
}

func (s *Service) execToggleFirewall(ctx context.Context, serverID, backend string, enabled bool) error {
	switch backend {
	case domain.FirewallBackendUFW:
		arg := "disable"
		if enabled {
			arg = "enable"
		}
		res, err := s.exec.Exec(ctx, serverID, []string{"ufw", "--force", arg}, nil, 30)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("%w: ufw %s failed: %s", domain.ErrPreconditionFailed, arg, strings.TrimSpace(string(res.Stderr)))
		}
		return nil
	case domain.FirewallBackendFirewalld:
		act := "stop"
		if enabled {
			act = "start"
		}
		res, err := s.exec.Exec(ctx, serverID, []string{"systemctl", act, "--", "firewalld.service"}, nil, 30)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("%w: firewalld %s failed: %s", domain.ErrPreconditionFailed, act, strings.TrimSpace(string(res.Stderr)))
		}
		return nil
	case domain.FirewallBackendIPTables:
		policy := "ACCEPT"
		if enabled {
			policy = "DROP"
		}
		res, err := s.exec.Exec(ctx, serverID, []string{"iptables", "-P", "INPUT", policy}, nil, 15)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("%w: iptables policy change failed: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(res.Stderr)))
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported firewall backend %q", domain.ErrPreconditionFailed, backend)
	}
}

// AddFirewallRule adds a validated firewall rule with optimistic concurrency
// (`expected_ruleset_hash`) and CTO Frozen L2 two-step anti-lockout confirmation.
func (s *Service) AddFirewallRule(ctx context.Context, actor domain.Actor, serverID string, req domain.AddFirewallRuleRequest) (*domain.FirewallStatus, error) {
	rule, err := domain.NormalizeAndValidateRule(domain.FirewallRule{
		Direction:  req.Direction,
		Action:     req.Action,
		Protocol:   req.Protocol,
		PortSpec:   req.PortSpec,
		SourceCIDR: req.SourceCIDR,
		Zone:       req.Zone,
		Comment:    req.Comment,
	})
	if err != nil {
		return nil, err
	}

	status, err := s.GetFirewall(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if status.Backend == domain.FirewallBackendNone {
		return nil, fmt.Errorf("%w: no supported firewall backend detected", domain.ErrPreconditionFailed)
	}
	if err := checkExpectedRulesetHash(req.ExpectedRulesetHash, status.RulesetHash); err != nil {
		return nil, err
	}

	actionHash := domain.ComputeActionHash("hostops.firewall.add", map[string]string{
		"server_id": serverID,
		"tuple":     domain.CanonicalRuleTuple(rule),
	})

	isOverride := false
	affectedPorts, warning := domain.AnalyzeLockoutImpact(*status, "add", &rule, nil)
	if len(affectedPorts) > 0 {
		binding := domain.LockoutTokenBinding{
			OrgID:        actor.OrgID,
			ActorID:      actor.ActorID,
			ServerID:     serverID,
			RulesetHash:  status.RulesetHash,
			ActionHash:   actionHash,
			AffectedPort: affectedPorts,
		}
		if strings.TrimSpace(req.ConfirmToken) == "" {
			tok, exp, merr := s.tokens.Mint(binding)
			if merr != nil {
				return nil, merr
			}
			return nil, &domain.LockoutConfirmRequiredError{
				ConfirmToken:  tok,
				ExpiresAt:     exp.Unix(),
				AffectedPorts: affectedPorts,
				Warning:       warning,
				ActionSummary: fmt.Sprintf("add %s %s %s/%s from %s on %s", rule.Action, rule.Direction, rule.PortSpec, rule.Protocol, rule.SourceCIDR, serverID),
				RulesetHash:   status.RulesetHash,
			}
		}
		if err := validateConfirmTarget(req.ConfirmTarget, serverID, affectedPorts); err != nil {
			return nil, err
		}
		if err := s.tokens.ConsumeContext(ctx, req.ConfirmToken, binding); err != nil {
			return nil, err
		}
		isOverride = true
	}

	if err := s.evaluateChangeGate(ctx, actor, "hostops.firewall.rule.add", "firewall_rule", serverID+"/"+rule.ID,
		fmt.Sprintf("add firewall rule %s %s/%s from %s", rule.Action, rule.PortSpec, rule.Protocol, rule.SourceCIDR),
		actionHash, map[string]any{
			"server_id":           serverID,
			"backend":             status.Backend,
			"rule":                rule,
			"l2_lockout_override": isOverride,
			"affected_ports":      affectedPorts,
		}); err != nil {
		return nil, err
	}

	if isOverride {
		s.recordAudit(ctx, actor, "firewall", "hostops.firewall.lockout_override.add", serverID+"/"+rule.ID, 200, map[string]any{
			"risk":                "high",
			"l2_lockout_override": true,
			"backend":             status.Backend,
			"rule":                rule,
			"affected_ports":      affectedPorts,
			"ruleset_hash":        status.RulesetHash,
		})
	}

	if err := s.applyFirewallRule(ctx, serverID, status.Backend, "add", rule); err != nil {
		return nil, err
	}

	if s.notes != nil && rule.Comment != "" {
		orgID := actor.OrgID
		if orgID == "" {
			orgID = "default"
		}
		_ = s.notes.UpsertFirewallNote(ctx, orgID, serverID, status.Backend, rule.ID, rule.Comment, s.nowFn().Unix())
	}
	return s.GetFirewall(ctx, serverID)
}

// DeleteFirewallRule deletes a rule by canonical rule ID with optimistic concurrency
// (`expected_ruleset_hash`) and CTO Frozen L2 two-step anti-lockout confirmation.
func (s *Service) DeleteFirewallRule(ctx context.Context, actor domain.Actor, serverID string, req domain.DeleteFirewallRuleRequest) (*domain.FirewallStatus, error) {
	ruleID := strings.TrimSpace(req.RuleID)
	if ruleID == "" {
		return nil, &domain.ValidationError{Message: "rule_id is required"}
	}

	status, err := s.GetFirewall(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if status.Backend == domain.FirewallBackendNone {
		return nil, fmt.Errorf("%w: no supported firewall backend detected", domain.ErrPreconditionFailed)
	}
	if err := checkExpectedRulesetHash(req.ExpectedRulesetHash, status.RulesetHash); err != nil {
		return nil, err
	}

	var target *domain.FirewallRule
	for i := range status.Rules {
		if status.Rules[i].ID == ruleID {
			r := status.Rules[i]
			target = &r
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("%w: firewall rule %q not found", domain.ErrNotFound, ruleID)
	}

	actionHash := domain.ComputeActionHash("hostops.firewall.delete", map[string]string{
		"server_id": serverID,
		"rule_id":   target.ID,
		"tuple":     domain.CanonicalRuleTuple(*target),
	})

	isOverride := false
	affectedPorts, warning := domain.AnalyzeLockoutImpact(*status, "delete", target, nil)
	if len(affectedPorts) > 0 {
		binding := domain.LockoutTokenBinding{
			OrgID:        actor.OrgID,
			ActorID:      actor.ActorID,
			ServerID:     serverID,
			RulesetHash:  status.RulesetHash,
			ActionHash:   actionHash,
			AffectedPort: affectedPorts,
		}
		if strings.TrimSpace(req.ConfirmToken) == "" {
			tok, exp, merr := s.tokens.Mint(binding)
			if merr != nil {
				return nil, merr
			}
			return nil, &domain.LockoutConfirmRequiredError{
				ConfirmToken:  tok,
				ExpiresAt:     exp.Unix(),
				AffectedPorts: affectedPorts,
				Warning:       warning,
				ActionSummary: fmt.Sprintf("delete %s %s %s/%s from %s on %s", target.Action, target.Direction, target.PortSpec, target.Protocol, target.SourceCIDR, serverID),
				RulesetHash:   status.RulesetHash,
			}
		}
		if err := validateConfirmTarget(req.ConfirmTarget, serverID, affectedPorts); err != nil {
			return nil, err
		}
		if err := s.tokens.ConsumeContext(ctx, req.ConfirmToken, binding); err != nil {
			return nil, err
		}
		isOverride = true
	}

	if err := s.evaluateChangeGate(ctx, actor, "hostops.firewall.rule.delete", "firewall_rule", serverID+"/"+target.ID,
		fmt.Sprintf("delete firewall rule %s %s/%s from %s", target.Action, target.PortSpec, target.Protocol, target.SourceCIDR),
		actionHash, map[string]any{
			"server_id":           serverID,
			"backend":             status.Backend,
			"rule":                *target,
			"l2_lockout_override": isOverride,
			"affected_ports":      affectedPorts,
		}); err != nil {
		return nil, err
	}

	if isOverride {
		s.recordAudit(ctx, actor, "firewall", "hostops.firewall.lockout_override.delete", serverID+"/"+target.ID, 200, map[string]any{
			"risk":                "high",
			"l2_lockout_override": true,
			"backend":             status.Backend,
			"rule":                *target,
			"affected_ports":      affectedPorts,
			"ruleset_hash":        status.RulesetHash,
		})
	}

	if err := s.applyFirewallRule(ctx, serverID, status.Backend, "delete", *target); err != nil {
		return nil, err
	}
	if s.notes != nil {
		_ = s.notes.DeleteFirewallNote(ctx, serverID, status.Backend, target.ID)
	}
	return s.GetFirewall(ctx, serverID)
}

func (s *Service) applyFirewallRule(ctx context.Context, serverID, backend, op string, rule domain.FirewallRule) error {
	protos := []string{rule.Protocol}
	if rule.Protocol == "both" {
		protos = []string{"tcp", "udp"}
	}
	switch backend {
	case domain.FirewallBackendUFW:
		// When deleting a rule parsed from `ufw show added` (inactive UFW), try
		// the exact rule specification first so short-form rules (e.g. `ufw allow 18080/tcp`)
		// are removed cleanly without mismatching UFW's delete parser.
		if op == "delete" {
			if rawArgv := domain.BuildUFWDeleteArgvFromRawSpec(rule.RawSpec); len(rawArgv) > 0 {
				res, err := s.exec.Exec(ctx, serverID, rawArgv, nil, 30)
				if err != nil {
					return err
				}
				combined := strings.ToLower(string(res.Stdout) + " " + string(res.Stderr))
				if res.ExitCode == 0 && !strings.Contains(combined, "could not delete") {
					return nil
				}
			}
		}
		for _, proto := range protos {
			argv := buildUFWArgv(op, rule, proto)
			res, err := s.exec.Exec(ctx, serverID, argv, nil, 30)
			if err != nil {
				return err
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("%w: ufw %s rule failed: %s", domain.ErrPreconditionFailed, op, strings.TrimSpace(string(res.Stderr)))
			}
		}
		return nil

	case domain.FirewallBackendFirewalld:
		for _, proto := range protos {
			argv := buildFirewalldArgv(op, rule, proto)
			res, err := s.exec.Exec(ctx, serverID, argv, nil, 30)
			if err != nil {
				return err
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("%w: firewall-cmd %s failed: %s", domain.ErrPreconditionFailed, op, strings.TrimSpace(string(res.Stderr)))
			}
		}
		if reloadRes, rerr := s.exec.Exec(ctx, serverID, []string{"firewall-cmd", "--reload"}, nil, 30); rerr != nil {
			return rerr
		} else if reloadRes.ExitCode != 0 {
			return fmt.Errorf("%w: firewall-cmd --reload failed: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(reloadRes.Stderr)))
		}
		return nil

	case domain.FirewallBackendIPTables:
		for _, proto := range protos {
			argv := buildIPTablesArgv(op, rule, proto)
			res, err := s.exec.Exec(ctx, serverID, argv, nil, 30)
			if err != nil {
				return err
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("%w: iptables %s failed: %s", domain.ErrPreconditionFailed, op, strings.TrimSpace(string(res.Stderr)))
			}
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported firewall backend %q", domain.ErrPreconditionFailed, backend)
	}
}

func buildUFWArgv(op string, rule domain.FirewallRule, proto string) []string {
	argv := []string{"ufw"}
	if op == "delete" {
		argv = append(argv, "--force", "delete")
	}
	argv = append(argv, rule.Action)
	if rule.Direction == "out" {
		argv = append(argv, "out")
	} else {
		argv = append(argv, "in")
	}
	src := rule.SourceCIDR
	if src == "0.0.0.0/0" || src == "::/0" || src == "" {
		src = "any"
	}
	argv = append(argv, "from", src, "to", "any")
	if rule.PortSpec != "" && rule.PortSpec != "any" {
		argv = append(argv, "port", rule.PortSpec)
	}
	if proto == "tcp" || proto == "udp" {
		argv = append(argv, "proto", proto)
	}
	if op == "add" && rule.Comment != "" {
		argv = append(argv, "comment", rule.Comment)
	}
	return argv
}

func buildFirewalldArgv(op string, rule domain.FirewallRule, proto string) []string {
	zone := rule.Zone
	if zone == "" {
		zone = "public"
	}
	// Simple inbound allow from anywhere with single/range port can use --add-port / --remove-port.
	if rule.Action == "allow" && (rule.SourceCIDR == "0.0.0.0/0" || rule.SourceCIDR == "") && rule.PortSpec != "any" && (proto == "tcp" || proto == "udp") {
		portArg := strings.ReplaceAll(rule.PortSpec, ":", "-") + "/" + proto
		flag := "--add-port=" + portArg
		if op == "delete" {
			if strings.HasPrefix(rule.RawSpec, "service:") {
				flag = "--remove-service=" + strings.TrimPrefix(rule.RawSpec, "service:")
			} else {
				flag = "--remove-port=" + portArg
			}
		}
		return []string{"firewall-cmd", "--permanent", "--zone=" + zone, flag}
	}
	// Rich rule for deny/reject or source CIDR restrictions.
	family := "ipv4"
	if strings.Contains(rule.SourceCIDR, ":") {
		family = "ipv6"
	}
	var rb strings.Builder
	rb.WriteString(`rule family="` + family + `"`)
	if rule.SourceCIDR != "" && rule.SourceCIDR != "0.0.0.0/0" && rule.SourceCIDR != "::/0" {
		rb.WriteString(` source address="` + rule.SourceCIDR + `"`)
	}
	if rule.PortSpec != "" && rule.PortSpec != "any" && (proto == "tcp" || proto == "udp") {
		rb.WriteString(` port port="` + strings.ReplaceAll(rule.PortSpec, ":", "-") + `" protocol="` + proto + `"`)
	}
	switch rule.Action {
	case "allow":
		rb.WriteString(" accept")
	case "reject":
		rb.WriteString(" reject")
	default:
		rb.WriteString(" drop")
	}
	flag := "--add-rich-rule=" + rb.String()
	if op == "delete" {
		flag = "--remove-rich-rule=" + rb.String()
	}
	return []string{"firewall-cmd", "--permanent", "--zone=" + zone, flag}
}

func buildIPTablesArgv(op string, rule domain.FirewallRule, proto string) []string {
	chain := "INPUT"
	if rule.Direction == "out" {
		chain = "OUTPUT"
	}
	flag := "-A"
	if op == "delete" {
		flag = "-D"
	}
	argv := []string{"iptables", flag, chain}
	if rule.SourceCIDR != "" && rule.SourceCIDR != "0.0.0.0/0" && rule.SourceCIDR != "::/0" {
		argv = append(argv, "-s", rule.SourceCIDR)
	}
	if proto == "tcp" || proto == "udp" {
		argv = append(argv, "-p", proto)
		if rule.PortSpec != "" && rule.PortSpec != "any" {
			argv = append(argv, "--dport", rule.PortSpec)
		}
	}
	if op == "add" && rule.Comment != "" {
		argv = append(argv, "-m", "comment", "--comment", rule.Comment)
	}
	target := "ACCEPT"
	switch rule.Action {
	case "deny":
		target = "DROP"
	case "reject":
		target = "REJECT"
	}
	argv = append(argv, "-j", target)
	return argv
}
