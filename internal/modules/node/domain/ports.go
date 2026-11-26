// Package domain defines the core ports, entities, and validation rules for
// the Node bounded context (agent routing, remote execution, host groups/tags,
// and internal mTLS PKI lifecycle).
package domain

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

var (
	ErrInvalidInput = errors.New("node: invalid input")
	ErrNotFound     = errors.New("node: not found")
	ErrConflict     = errors.New("node: conflict")
)

var (
	serverIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	hexColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

// ValidServerID validates hybrid v1 ULID and legacy 16-hex server IDs (Decision D1).
func ValidServerID(id string) bool {
	return serverIDRe.MatchString(id)
}

// AgentRouter abstracts Hub connection lookup and reverse-tunnel dialing so
// higher-level bounded contexts never access raw Hub connection maps directly.
type AgentRouter interface {
	DialControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, error)
	DialVerifiedControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, context.Context, error)
	HostStatus(hostID string) hub.Status
	Disconnect(hostID string)
}

// ExecRequest describes a bounded remote command execution on a managed host.
type ExecRequest struct {
	Command string
	Args    []string
	WorkDir string
	Env     map[string]string
}

// ExecResult captures combined stdout/stderr and exit code from NodeExecutor.Exec.
type ExecResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int32
}

// FileMeta is a transport-independent file metadata projection.
type FileMeta struct {
	Name       string
	Path       string
	Size       int64
	Mode       uint32
	ModeString string
	ModTime    int64
	IsDir      bool
	IsSymlink  bool
	LinkTarget string
	Owner      string
	Group      string
}

// NodeExecutor abstracts high-level remote host operations over AgentRouter.
type NodeExecutor interface {
	Exec(ctx context.Context, hostID string, req ExecRequest) (*ExecResult, error)
	ReadFile(ctx context.Context, hostID, path string, maxSize int64) ([]byte, *FileMeta, error)
	WriteFile(ctx context.Context, hostID, path string, data []byte, mode uint32, overwrite bool) (*FileMeta, error)
	ListDir(ctx context.Context, hostID, path string) ([]FileMeta, error)
	MakeDir(ctx context.Context, hostID, path string) error
	Rename(ctx context.Context, hostID, from, to string) error
	Remove(ctx context.Context, hostID string, paths []string) error
	Chmod(ctx context.Context, hostID, path string, mode uint32) error
}

// ServerGroup is a logical grouping of managed hosts.
type ServerGroup struct {
	ID          string `json:"id"`
	OrgID       string `json:"org_id"`
	Name        string `json:"name"`
	Color       string `json:"color"`
	Description string `json:"description"`
	SortOrder   int    `json:"sort_order"`
	HostCount   int    `json:"host_count"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// GroupCreateInput holds validated parameters for creating a server group.
type GroupCreateInput struct {
	OrgID       string
	Name        string
	Color       string
	Description string
	SortOrder   int
}

// GroupPatch holds optional fields for updating a server group.
type GroupPatch struct {
	Name        *string
	Color       *string
	Description *string
	SortOrder   *int
}

// ServerPatch holds optional fields for PATCH /api/servers/{id}.
type ServerPatch struct {
	Name    *string
	GroupID *string
	Tags    *[]string
	Note    *string
}

// ServerFilter specifies query parameters for GET /api/servers.
type ServerFilter struct {
	GroupID string
	Tag     string
	Status  string // "" | "online" | "offline"
	Query   string
}

// ServerView is the enriched host inventory payload returned by GET /api/servers.
// It preserves all legacy fields while adding Wave 1B group, tag, mTLS, note,
// and capability fields.
type ServerView struct {
	*store.Server
	hub.Status
	GroupName                  string   `json:"group_name"`
	Tags                       []string `json:"tags"`
	Capabilities               []string `json:"capabilities"`
	AgentControlTunnelAttached *bool    `json:"agent_control_tunnel_attached,omitempty"`
}

// GroupRepository persists server_groups.
type GroupRepository interface {
	ListGroups(ctx context.Context, orgID string) ([]*ServerGroup, error)
	GetGroup(ctx context.Context, id string) (*ServerGroup, error)
	CreateGroup(ctx context.Context, in GroupCreateInput) (*ServerGroup, error)
	UpdateGroup(ctx context.Context, id string, patch GroupPatch) (*ServerGroup, error)
	DeleteGroup(ctx context.Context, id string) error
}

// ServerRepository reads and updates managed server inventory & tags.
type ServerRepository interface {
	ListServers(ctx context.Context) ([]*store.Server, error)
	ListServerTagsMap(ctx context.Context) (map[string][]string, error)
	UpdateServerMetadata(ctx context.Context, id string, patch ServerPatch) error
}

// PKIRepository persists internal CA authorities and agent leaf certificates.
type PKIRepository interface {
	LoadActiveCA(ctx context.Context, orgID string) (authorityID string, certPEM, keyPEM []byte, err error)
	SaveActiveCA(ctx context.Context, orgID, authorityID, commonName, fingerprint string, certPEM, keyPEM []byte, notBefore, notAfter int64) error
	ListAgentCertificatesByState(ctx context.Context, states ...string) ([]*store.AgentCertificate, error)
	RevokeAgentCertificate(ctx context.Context, fingerprint, reason string) error
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ValidateGroupName trims and validates a server group name (1..64 chars).
func ValidateGroupName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 64 || hasControlRune(name) {
		return "", ErrInvalidInput
	}
	return name, nil
}

// ValidateGroupColor validates an optional hex color string (default #6366f1).
func ValidateGroupColor(raw string) (string, error) {
	c := strings.TrimSpace(raw)
	if c == "" {
		return "#6366f1", nil
	}
	if !hexColorRe.MatchString(c) {
		return "", ErrInvalidInput
	}
	return strings.ToLower(c), nil
}

// ValidateDescription trims and validates a short description (<= 256 runes).
func ValidateDescription(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if !utf8.ValidString(d) || utf8.RuneCountInString(d) > 256 {
		return "", ErrInvalidInput
	}
	return d, nil
}

// ValidateNote trims and validates a server note (<= 512 runes).
func ValidateNote(raw string) (string, error) {
	n := strings.TrimSpace(raw)
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > 512 {
		return "", ErrInvalidInput
	}
	return n, nil
}

// NormalizeTags validates, trims, deduplicates, and sorts host tags.
func NormalizeTags(raw []string) ([]string, error) {
	if len(raw) > 20 {
		return nil, ErrInvalidInput
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		tag := strings.TrimSpace(t)
		if tag == "" || !utf8.ValidString(tag) || utf8.RuneCountInString(tag) > 32 || hasControlRune(tag) {
			return nil, ErrInvalidInput
		}
		if _, dup := seen[tag]; dup {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
	}
	sort.Strings(out)
	return out, nil
}
