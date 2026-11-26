package domain

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ProcessInfo represents a single running process on a managed host.
type ProcessInfo struct {
	PID        int     `json:"pid"`
	PPID       int     `json:"ppid"`
	User       string  `json:"user"`
	CPUPercent float64 `json:"cpu_percent"`
	MemPercent float64 `json:"mem_percent"`
	RSSBytes   int64   `json:"rss_bytes"`
	Stat       string  `json:"stat"`
	Command    string  `json:"command"`
}

// ListeningPort represents a listening TCP or UDP socket and its owning process.
type ListeningPort struct {
	Protocol  string `json:"protocol"` // "tcp" | "udp" | "tcp6" | "udp6"
	LocalAddr string `json:"local_addr"`
	Port      uint32 `json:"port"`
	PID       int    `json:"pid,omitempty"`
	Process   string `json:"process,omitempty"`
	State     string `json:"state,omitempty"`
}

// ProcessListResult is returned by GET /api/servers/{id}/processes.
type ProcessListResult struct {
	Processes []ProcessInfo   `json:"processes"`
	Ports     []ListeningPort `json:"ports,omitempty"`
}

var allowedKillSignals = map[string]string{
	"":        "TERM",
	"TERM":    "TERM",
	"SIGTERM": "TERM",
	"15":      "TERM",
	"KILL":    "KILL",
	"SIGKILL": "KILL",
	"9":       "KILL",
	"HUP":     "HUP",
	"SIGHUP":  "HUP",
	"1":       "HUP",
	"INT":     "INT",
	"SIGINT":  "INT",
	"2":       "INT",
	"USR1":    "USR1",
	"SIGUSR1": "USR1",
	"USR2":    "USR2",
	"SIGUSR2": "USR2",
}

// ValidateKillSignal normalizes and validates a POSIX signal against a strict allowlist.
func ValidateKillSignal(sig string) (string, error) {
	norm, ok := allowedKillSignals[strings.ToUpper(strings.TrimSpace(sig))]
	if !ok {
		return "", &ValidationError{
			Message: fmt.Sprintf("unsupported signal %q (allowed: TERM, KILL, HUP, INT, USR1, USR2)", sig),
			Details: map[string]any{"signal": sig},
		}
	}
	return norm, nil
}

// ValidateKillTarget protects PID 1, non-positive PIDs, and opshub-agent itself.
func ValidateKillTarget(pid int, command string) error {
	if pid <= 0 {
		return &ValidationError{
			Message: fmt.Sprintf("invalid pid %d", pid),
			Details: map[string]any{"pid": pid},
		}
	}
	if pid == 1 {
		return fmt.Errorf("%w: cannot kill PID 1 (init/systemd)", ErrForbidden)
	}
	if strings.Contains(strings.ToLower(command), "opshub-agent") {
		return fmt.Errorf("%w: cannot kill opshub-agent process (pid %d)", ErrForbidden, pid)
	}
	return nil
}

// ParsePSOutput parses output of `ps -eo pid,ppid,user,%cpu,%mem,rss,stat,args --no-headers`.
func ParsePSOutput(out string) []ProcessInfo {
	procs := make([]ProcessInfo, 0)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		ppid, _ := strconv.Atoi(fields[1])
		cpuPct, _ := strconv.ParseFloat(fields[3], 64)
		memPct, _ := strconv.ParseFloat(fields[4], 64)
		rssKB, _ := strconv.ParseInt(fields[5], 10, 64)
		cmd := strings.Join(fields[7:], " ")
		procs = append(procs, ProcessInfo{
			PID:        pid,
			PPID:       ppid,
			User:       fields[2],
			CPUPercent: cpuPct,
			MemPercent: memPct,
			RSSBytes:   rssKB * 1024,
			Stat:       fields[6],
			Command:    cmd,
		})
	}
	sort.Slice(procs, func(i, j int) bool {
		if procs[i].CPUPercent != procs[j].CPUPercent {
			return procs[i].CPUPercent > procs[j].CPUPercent
		}
		return procs[i].PID < procs[j].PID
	})
	return procs
}

var (
	ssProcRe      = regexp.MustCompile(`"([^"]+)",pid=(\d+)`)
	netstatProcRe = regexp.MustCompile(`^(\d+)/(.+)$`)
)

func splitHostPortLoose(addr string) (string, uint32, bool) {
	// Handle ss format like "*:80", "0.0.0.0:22", "[::]:443", "127.0.0.1%lo:53", ":::22".
	if host, portStr, err := net.SplitHostPort(addr); err == nil {
		p, perr := strconv.ParseUint(portStr, 10, 32)
		if perr == nil && p > 0 && p <= 65535 {
			return host, uint32(p), true
		}
	}
	idx := strings.LastIndex(addr, ":")
	if idx < 0 || idx == len(addr)-1 {
		return "", 0, false
	}
	host := addr[:idx]
	portStr := addr[idx+1:]
	p, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil || p == 0 || p > 65535 {
		return "", 0, false
	}
	return strings.Trim(host, "[]"), uint32(p), true
}

// ParseSSOutput parses output of `ss -tulnpH`.
func ParseSSOutput(out string) []ListeningPort {
	ports := make([]ListeningPort, 0)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Netid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		state := fields[1]
		local := fields[4]
		host, port, ok := splitHostPortLoose(local)
		if !ok {
			continue
		}
		lp := ListeningPort{
			Protocol:  proto,
			LocalAddr: host,
			Port:      port,
			State:     state,
		}
		if len(fields) >= 7 {
			rest := strings.Join(fields[6:], " ")
			if m := ssProcRe.FindStringSubmatch(rest); len(m) == 3 {
				lp.Process = m[1]
				lp.PID, _ = strconv.Atoi(m[2])
			}
		}
		ports = append(ports, lp)
	}
	sortListeningPorts(ports)
	return ports
}

// ParseNetstatOutput parses output of `netstat -tulnp` as a fallback when `ss` is absent.
func ParseNetstatOutput(out string) []ListeningPort {
	ports := make([]ListeningPort, 0)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Active") || strings.HasPrefix(line, "Proto") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if !strings.HasPrefix(proto, "tcp") && !strings.HasPrefix(proto, "udp") {
			continue
		}
		host, port, ok := splitHostPortLoose(fields[3])
		if !ok {
			continue
		}
		lp := ListeningPort{
			Protocol:  proto,
			LocalAddr: host,
			Port:      port,
		}
		var pidField string
		if strings.HasPrefix(proto, "tcp") && len(fields) >= 7 {
			lp.State = fields[5]
			pidField = fields[6]
		} else {
			lp.State = "UNCONN"
			pidField = fields[len(fields)-1]
		}
		if m := netstatProcRe.FindStringSubmatch(pidField); len(m) == 3 {
			lp.PID, _ = strconv.Atoi(m[1])
			lp.Process = strings.TrimSuffix(m[2], ":")
		}
		ports = append(ports, lp)
	}
	sortListeningPorts(ports)
	return ports
}

func sortListeningPorts(ports []ListeningPort) {
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Port != ports[j].Port {
			return ports[i].Port < ports[j].Port
		}
		if ports[i].Protocol != ports[j].Protocol {
			return ports[i].Protocol < ports[j].Protocol
		}
		return ports[i].LocalAddr < ports[j].LocalAddr
	})
}
