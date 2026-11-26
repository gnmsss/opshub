package domain

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var validPackageNameRe = regexp.MustCompile(`^[a-zA-Z0-9.+:@_-]{1,128}$`)

// PackageUpdate represents a single upgradable OS package.
type PackageUpdate struct {
	Name             string `json:"name"`
	CurrentVersion   string `json:"current_version"`
	CandidateVersion string `json:"candidate_version"`
	Repository       string `json:"repository,omitempty"`
	IsSecurity       bool   `json:"is_security"`
}

// PackageUpdatesResult summarizes upgradable packages on a host.
type PackageUpdatesResult struct {
	ServerID      string          `json:"server_id"`
	Manager       string          `json:"manager"` // "apt" | "dnf" | "yum" | "apk"
	Updates       []PackageUpdate `json:"updates"`
	TotalCount    int             `json:"total_count"`
	SecurityCount int             `json:"security_count"`
}

// PackageUpgradeRequest configures an OS package upgrade invocation.
type PackageUpgradeRequest struct {
	Packages     []string `json:"packages"`
	SecurityOnly bool     `json:"security_only"`
	DryRun       bool     `json:"dry_run,omitempty"`
}

// PackageUpgradeEvent is streamed as NDJSON during package upgrades.
type PackageUpgradeEvent struct {
	Type     string   `json:"type"` // "start" | "output" | "done" | "error"
	Manager  string   `json:"manager,omitempty"`
	Stream   string   `json:"stream,omitempty"` // "stdout" | "stderr"
	Data     string   `json:"data,omitempty"`
	Packages []string `json:"packages,omitempty"`
	ExitCode int32    `json:"exit_code,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// ValidatePackageName enforces strict allowlisted package names without flag injection.
func ValidatePackageName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || strings.HasPrefix(name, "-") || !validPackageNameRe.MatchString(name) {
		return "", &ValidationError{
			Message: fmt.Sprintf("invalid package name %q", raw),
			Details: map[string]any{"package": raw},
		}
	}
	return name, nil
}

// ValidatePackageList validates and deduplicates a list of package names.
func ValidatePackageList(raw []string) ([]string, error) {
	if len(raw) > 200 {
		return nil, &ValidationError{Message: "at most 200 packages may be upgraded per request"}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		clean, err := ValidatePackageName(item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out, nil
}

// ParseAptListUpgradable parses output from `apt list --upgradable` or
// `apt-get -s -o Debug::NoLocking=true upgrade` into structured updates.
func ParseAptListUpgradable(output string) []PackageUpdate {
	byName := make(map[string]PackageUpdate)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Listing") || strings.HasPrefix(line, "WARNING:") {
			continue
		}
		// Format 1: apt list --upgradable
		// openssl/noble-security,noble-updates 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
		if slashIdx := strings.IndexByte(line, '/'); slashIdx > 0 && strings.Contains(line, "[upgradable from:") {
			name := strings.TrimSpace(line[:slashIdx])
			rest := line[slashIdx+1:]
			fields := strings.Fields(rest)
			if len(fields) < 2 {
				continue
			}
			repo := fields[0]
			candidate := fields[1]
			current := ""
			if fromIdx := strings.Index(line, "[upgradable from:"); fromIdx >= 0 {
				curPart := line[fromIdx+len("[upgradable from:"):]
				if endIdx := strings.IndexByte(curPart, ']'); endIdx >= 0 {
					current = strings.TrimSpace(curPart[:endIdx])
				}
			}
			byName[name] = PackageUpdate{
				Name:             name,
				CurrentVersion:   current,
				CandidateVersion: candidate,
				Repository:       repo,
				IsSecurity:       strings.Contains(strings.ToLower(repo), "security"),
			}
			continue
		}
		// Format 2: apt-get -s upgrade
		// Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
		if strings.HasPrefix(line, "Inst ") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			name := fields[1]
			current := ""
			if b1 := strings.IndexByte(line, '['); b1 >= 0 {
				if b2 := strings.IndexByte(line[b1:], ']'); b2 > 0 {
					current = strings.TrimSpace(line[b1+1 : b1+b2])
				}
			}
			candidate := ""
			repo := ""
			if p1 := strings.IndexByte(line, '('); p1 >= 0 {
				if p2 := strings.LastIndexByte(line, ')'); p2 > p1 {
					inner := strings.Fields(line[p1+1 : p2])
					if len(inner) >= 1 {
						candidate = inner[0]
					}
					if len(inner) >= 2 {
						repo = inner[1]
					}
				}
			}
			byName[name] = PackageUpdate{
				Name:             name,
				CurrentVersion:   current,
				CandidateVersion: candidate,
				Repository:       repo,
				IsSecurity:       strings.Contains(strings.ToLower(line), "security"),
			}
		}
	}
	return sortPackageUpdates(byName)
}

// ParseDnfCheckUpdate parses `dnf/yum check-update` and marks packages present in
// securitySet (from `dnf updateinfo list updates security`) as security patches.
func ParseDnfCheckUpdate(checkOut, securityOut string) []PackageUpdate {
	secPkgs := ParseDnfSecurityPackages(securityOut)
	byName := make(map[string]PackageUpdate)
	for _, rawLine := range strings.Split(checkOut, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Obsoleting") || strings.HasPrefix(line, "Security:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pkgWithArch := fields[0]
		if !strings.Contains(pkgWithArch, ".") {
			continue
		}
		candidate := fields[1]
		repo := fields[2]
		name := pkgWithArch
		if dot := strings.LastIndexByte(pkgWithArch, '.'); dot > 0 {
			name = pkgWithArch[:dot]
		}
		if _, err := ValidatePackageName(name); err != nil {
			continue
		}
		isSec := secPkgs[name] || secPkgs[pkgWithArch] || strings.Contains(strings.ToLower(repo), "security")
		byName[name] = PackageUpdate{
			Name:             name,
			CandidateVersion: candidate,
			Repository:       repo,
			IsSecurity:       isSec,
		}
	}
	return sortPackageUpdates(byName)
}

// ParseDnfSecurityPackages extracts package names listed by `dnf updateinfo list updates security`.
func ParseDnfSecurityPackages(output string) map[string]bool {
	out := make(map[string]bool)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Last metadata") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		// e.g. RLSA-2026:1234 Important/Sec. openssl-3.0.7-28.el9.x86_64
		nevra := fields[len(fields)-1]
		// Strip arch suffix
		if dot := strings.LastIndexByte(nevra, '.'); dot > 0 {
			nevra = nevra[:dot]
		}
		// Strip release and version (last two '-' segments)
		if i1 := strings.LastIndexByte(nevra, '-'); i1 > 0 {
			if i2 := strings.LastIndexByte(nevra[:i1], '-'); i2 > 0 {
				out[nevra[:i2]] = true
			}
		}
		out[nevra] = true
	}
	return out
}

// ParseApkUpgradable parses `apk version -l '<'` output.
// Example line: `openssl-3.1.4-r5                    < 3.1.6-r0`
func ParseApkUpgradable(output string) []PackageUpdate {
	byName := make(map[string]PackageUpdate)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Installed:") {
			continue
		}
		idx := strings.Index(line, "<")
		if idx < 0 {
			continue
		}
		left := strings.TrimSpace(line[:idx])
		candidate := strings.TrimSpace(line[idx+1:])
		if left == "" || candidate == "" {
			continue
		}
		name := left
		current := ""
		// Split apk name-ver-rN
		if i1 := strings.LastIndexByte(left, '-'); i1 > 0 {
			if i2 := strings.LastIndexByte(left[:i1], '-'); i2 > 0 {
				name = left[:i2]
				current = left[i2+1:]
			}
		}
		if _, err := ValidatePackageName(name); err != nil {
			continue
		}
		byName[name] = PackageUpdate{
			Name:             name,
			CurrentVersion:   current,
			CandidateVersion: candidate,
			IsSecurity:       false,
		}
	}
	return sortPackageUpdates(byName)
}

func sortPackageUpdates(byName map[string]PackageUpdate) []PackageUpdate {
	out := make([]PackageUpdate, 0, len(byName))
	for _, u := range byName {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsSecurity != out[j].IsSecurity {
			return out[i].IsSecurity
		}
		return out[i].Name < out[j].Name
	})
	return out
}
