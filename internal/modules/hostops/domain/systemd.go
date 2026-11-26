package domain

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultServiceLogLines = 200
	MaxServiceLogLines     = 5000
	MaxServiceLogLineBytes = 16384 // 16 KiB per line (RFC §3.2.1)
)

// SystemdUnitNameRe is the frozen CTO security regex: forbids leading '-' to
// prevent CLI flag injection and requires a '.service' suffix.
var SystemdUnitNameRe = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9@_.:-]*\.service$`)

// safeSinceRe strictly validates journalctl --since inputs so no flags or control
// characters can be injected.
var safeSinceRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9:+._ -]{0,63}$`)

// ProtectedSystemdUnits cannot be stopped, disabled, or masked through the API.
var ProtectedSystemdUnits = map[string]bool{
	"opshub-agent.service": true,
	"sshd.service":         true,
	"ssh.service":          true,
}

var allowedUnitActions = map[string]bool{
	"start":   true,
	"stop":    true,
	"restart": true,
	"reload":  true,
	"enable":  true,
	"disable": true,
}

// SystemdUnit represents a managed systemd service unit.
type SystemdUnit struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	LoadState     string `json:"load_state"`
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	UnitFileState string `json:"unit_file_state"`
	Enabled       bool   `json:"enabled"`
	MainPID       int32  `json:"main_pid,omitempty"`
	MemoryBytes   uint64 `json:"memory_bytes,omitempty"`
	ActiveEnterTS int64  `json:"active_enter_ts,omitempty"`
}

// ServiceListResult is returned by GET /api/servers/{id}/services.
type ServiceListResult struct {
	SystemdAvailable bool          `json:"systemd_available"`
	Units            []SystemdUnit `json:"units"`
}

// UnitLogEntry is a single bounded journalctl log line.
type UnitLogEntry struct {
	Line      string `json:"line"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ServiceLogsResult is returned by GET /api/servers/{id}/services/{unit}/logs.
type ServiceLogsResult struct {
	Unit      string         `json:"unit"`
	Lines     int            `json:"lines"`
	Truncated bool           `json:"truncated"`
	Entries   []UnitLogEntry `json:"entries"`
}

// ValidateUnitName validates unit against the frozen CTO regex.
func ValidateUnitName(unit string) error {
	if len(unit) == 0 || len(unit) > 256 || !SystemdUnitNameRe.MatchString(unit) {
		return &ValidationError{
			Message: fmt.Sprintf("invalid systemd unit name %q", unit),
			Details: map[string]any{"unit": unit},
		}
	}
	return nil
}

// ValidateUnitAction validates that action is in the strict allowlist.
func ValidateUnitAction(action string) error {
	if !allowedUnitActions[action] {
		return &ValidationError{
			Message: fmt.Sprintf("invalid systemd action %q (allowed: start, stop, restart, reload, enable, disable)", action),
			Details: map[string]any{"action": action},
		}
	}
	return nil
}

// CheckProtectedUnitAction blocks stopping/disabling/masking critical units
// (opshub-agent.service, sshd.service, ssh.service).
func CheckProtectedUnitAction(unit, action string) error {
	if ProtectedSystemdUnits[strings.ToLower(unit)] && (action == "stop" || action == "disable" || action == "mask") {
		return fmt.Errorf("%w: cannot %s protected system unit %s", ErrForbidden, action, unit)
	}
	return nil
}

// ValidateJournalSince validates an optional journalctl --since value.
func ValidateJournalSince(since string) (string, error) {
	s := strings.TrimSpace(since)
	if s == "" {
		return "", nil
	}
	if !safeSinceRe.MatchString(s) {
		return "", &ValidationError{
			Message: fmt.Sprintf("invalid since parameter %q", since),
			Details: map[string]any{"since": since},
		}
	}
	return s, nil
}

// NormalizeLogLines clamps requested journal line counts into [1, MaxServiceLogLines].
func NormalizeLogLines(lines int) int {
	if lines <= 0 {
		return DefaultServiceLogLines
	}
	if lines > MaxServiceLogLines {
		return MaxServiceLogLines
	}
	return lines
}

// ParseSystemctlListUnits parses output of:
// `systemctl list-units --type=service --all --no-pager --no-legend --plain`
func ParseSystemctlListUnits(out string) map[string]SystemdUnit {
	units := make(map[string]SystemdUnit)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		name := fields[0]
		if !strings.HasSuffix(name, ".service") {
			continue
		}
		desc := ""
		if len(fields) > 4 {
			desc = strings.Join(fields[4:], " ")
		}
		units[name] = SystemdUnit{
			Name:        name,
			LoadState:   fields[1],
			ActiveState: fields[2],
			SubState:    fields[3],
			Description: desc,
		}
	}
	return units
}

// ParseSystemctlListUnitFiles parses output of:
// `systemctl list-unit-files --type=service --no-pager --no-legend`
func ParseSystemctlListUnitFiles(out string) map[string]string {
	states := make(map[string]string)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		if !strings.HasSuffix(name, ".service") {
			continue
		}
		states[name] = fields[1]
	}
	return states
}

// MergeAndFilterSystemdUnits merges list-units and list-unit-files maps and
// filters by optional status ("running"|"stopped"|"failed") and query substring.
func MergeAndFilterSystemdUnits(units map[string]SystemdUnit, unitFiles map[string]string, statusFilter, query string) []SystemdUnit {
	merged := make(map[string]SystemdUnit, len(units)+len(unitFiles))
	for k, v := range units {
		if uf, ok := unitFiles[k]; ok {
			v.UnitFileState = uf
			v.Enabled = uf == "enabled" || uf == "enabled-runtime"
		}
		merged[k] = v
	}
	for name, uf := range unitFiles {
		// Skip template unit files like getty@.service unless already instantiated.
		if strings.Contains(name, "@.service") {
			continue
		}
		if _, exists := merged[name]; !exists {
			merged[name] = SystemdUnit{
				Name:          name,
				LoadState:     "loaded",
				ActiveState:   "inactive",
				SubState:      "dead",
				UnitFileState: uf,
				Enabled:       uf == "enabled" || uf == "enabled-runtime",
			}
		}
	}

	sf := strings.ToLower(strings.TrimSpace(statusFilter))
	q := strings.ToLower(strings.TrimSpace(query))

	result := make([]SystemdUnit, 0, len(merged))
	for _, u := range merged {
		if sf != "" {
			switch sf {
			case "running", "active":
				if u.ActiveState != "active" && u.SubState != "running" {
					continue
				}
			case "stopped", "inactive":
				if u.ActiveState != "inactive" && u.ActiveState != "deactivating" {
					continue
				}
			case "failed":
				if u.ActiveState != "failed" && u.SubState != "failed" {
					continue
				}
			}
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(u.Name), q) && !strings.Contains(strings.ToLower(u.Description), q) {
				continue
			}
		}
		result = append(result, u)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result
}

// ParseSystemctlShow parses key=value output from `systemctl show -- <unit>`.
func ParseSystemctlShow(unitName, out string) SystemdUnit {
	u := SystemdUnit{Name: unitName}
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "Id":
			if v != "" {
				u.Name = v
			}
		case "Description":
			u.Description = v
		case "LoadState":
			u.LoadState = v
		case "ActiveState":
			u.ActiveState = v
		case "SubState":
			u.SubState = v
		case "UnitFileState":
			u.UnitFileState = v
			u.Enabled = v == "enabled" || v == "enabled-runtime"
		case "MainPID":
			if n, err := strconv.ParseInt(v, 10, 32); err == nil && n > 0 {
				u.MainPID = int32(n)
			}
		case "MemoryCurrent":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil && n < (1<<62) {
				u.MemoryBytes = n
			}
		case "ActiveEnterTimestampMonotonic":
			// Ignored; prefer ActiveEnterTimestamp if numeric or leave 0.
		}
	}
	return u
}

// ParseBoundedJournalLogs bounds both total lines and per-line byte length (16 KiB).
func ParseBoundedJournalLogs(unit, out string, maxLines int) ServiceLogsResult {
	maxLines = NormalizeLogLines(maxLines)
	rawLines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(rawLines) == 1 && rawLines[0] == "" {
		return ServiceLogsResult{Unit: unit, Lines: 0, Entries: []UnitLogEntry{}}
	}
	truncatedAny := false
	if len(rawLines) > maxLines {
		rawLines = rawLines[len(rawLines)-maxLines:]
		truncatedAny = true
	}
	entries := make([]UnitLogEntry, 0, len(rawLines))
	for _, l := range rawLines {
		trunc := false
		if len(l) > MaxServiceLogLineBytes {
			l = l[:MaxServiceLogLineBytes]
			trunc = true
			truncatedAny = true
		}
		entries = append(entries, UnitLogEntry{
			Line:      l,
			Truncated: trunc,
		})
	}
	return ServiceLogsResult{
		Unit:      unit,
		Lines:     len(entries),
		Truncated: truncatedAny,
		Entries:   entries,
	}
}
