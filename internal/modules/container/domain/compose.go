package domain

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	DefaultComposeFile = "docker-compose.yml"
	MaxComposeYAMLSize = 2 * 1024 * 1024 // 2 MiB
	MaxComposeEnvSize  = 512 * 1024      // 512 KiB
)

var (
	ErrComposeInvalidInput     = errors.New("container: invalid compose input")
	ErrComposeNotFound         = errors.New("container: compose project not found")
	ErrComposeAlreadyExists    = errors.New("container: compose project already exists")
	ErrComposeRevisionConflict = errors.New("container: compose project revision conflict")

	composeProjectNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	composeFileNameRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}\.(yml|yaml)$`)
)

// ComposeProject represents a persisted, online-managed Docker Compose project.
type ComposeProject struct {
	ID          string `json:"id"`
	OrgID       string `json:"org_id"`
	ServerID    string `json:"server_id"`
	Name        string `json:"name"`
	WorkDir     string `json:"work_dir"`
	ComposeFile string `json:"compose_file"`
	EnvEnc      string `json:"-"`
	Revision    int    `json:"revision"`
	KeyVersion  int    `json:"key_version"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// ComposeFilesView represents live/persisted docker-compose.yml and .env files.
type ComposeFilesView struct {
	Project     string   `json:"project"`
	ServerID    string   `json:"server_id"`
	WorkDir     string   `json:"work_dir"`
	ComposeFile string   `json:"compose_file"`
	ComposeYAML string   `json:"compose_yaml"`
	EnvContent  string   `json:"env_content"`
	EnvMasked   string   `json:"env_masked"`
	EnvKeys     []string `json:"env_keys"`
	Revision    int      `json:"revision"`
	Managed     bool     `json:"managed"`
	UpdatedAt   int64    `json:"updated_at,omitempty"`
}

// ComposeRepository persists managed compose_projects metadata and encrypted .env.
type ComposeRepository interface {
	GetByName(ctx context.Context, orgID, serverID, name string) (*ComposeProject, error)
	ListByServer(ctx context.Context, orgID, serverID string) ([]*ComposeProject, error)
	Create(ctx context.Context, proj *ComposeProject) error
	UpdateWithRevision(ctx context.Context, proj *ComposeProject, expectedRevision int) error
	Delete(ctx context.Context, orgID, serverID, name string) error
}

// ComposeRunner executes docker compose lifecycle commands and discovers live projects.
type ComposeRunner interface {
	UpDetached(ctx context.Context, serverID, projectName, workDir, composeFile string, out func([]byte)) error
	DiscoverProject(ctx context.Context, serverID, projectName string) (workDir, composeFile string, err error)
}

// ValidateProjectName enforces ^[a-z0-9][a-z0-9_-]{0,62}$ and blocks reserved route names.
func ValidateProjectName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if !composeProjectNameRe.MatchString(name) {
		return "", fmt.Errorf("%w: project name must match ^[a-z0-9][a-z0-9_-]{0,62}$", ErrComposeInvalidInput)
	}
	if name == "projects" || name == "receipts" {
		return "", fmt.Errorf("%w: project name %q is reserved", ErrComposeInvalidInput, name)
	}
	return name, nil
}

var protectedSystemRoots = []string{
	"/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64",
	"/proc", "/run", "/sbin", "/sys", "/usr", "/var/lib/docker",
}

var disallowedBareDirectories = map[string]bool{
	"/var":  true,
	"/opt":  true,
	"/home": true,
	"/srv":  true,
	"/tmp":  true,
	"/root": true,
}

// ValidateWorkDir enforces a clean absolute host directory outside protected system roots.
func ValidateWorkDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 1024 || !utf8.ValidString(trimmed) {
		return "", fmt.Errorf("%w: work_dir is required and must be valid UTF-8 <= 1024 bytes", ErrComposeInvalidInput)
	}
	if strings.IndexFunc(trimmed, unicode.IsControl) != -1 {
		return "", fmt.Errorf("%w: work_dir contains control characters", ErrComposeInvalidInput)
	}
	if !path.IsAbs(trimmed) || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%w: work_dir must be a clean absolute path without '..'", ErrComposeInvalidInput)
	}
	cleaned := path.Clean(trimmed)
	for _, root := range protectedSystemRoots {
		if cleaned == root || (root != "/" && strings.HasPrefix(cleaned, root+"/")) {
			return "", fmt.Errorf("%w: work_dir %q is inside a protected system directory", ErrComposeInvalidInput, cleaned)
		}
	}
	if disallowedBareDirectories[cleaned] {
		return "", fmt.Errorf("%w: work_dir %q must be a dedicated project subdirectory", ErrComposeInvalidInput, cleaned)
	}
	return cleaned, nil
}

// ValidateComposeFilename validates a compose file basename (defaulting to docker-compose.yml).
func ValidateComposeFilename(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return DefaultComposeFile, nil
	}
	if strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
		return "", fmt.Errorf("%w: compose_file must be a plain filename", ErrComposeInvalidInput)
	}
	if !composeFileNameRe.MatchString(name) {
		return "", fmt.Errorf("%w: compose_file must end with .yml or .yaml", ErrComposeInvalidInput)
	}
	return name, nil
}

// ValidateComposeYAML checks basic YAML syntax and required Compose structure
// (top-level mapping with a non-empty services mapping and no duplicate keys).
func ValidateComposeYAML(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%w: compose_yaml must not be empty", ErrComposeInvalidInput)
	}
	if len(raw) > MaxComposeYAMLSize {
		return fmt.Errorf("%w: compose_yaml exceeds %d bytes", ErrComposeInvalidInput, MaxComposeYAMLSize)
	}
	if !utf8.ValidString(raw) {
		return fmt.Errorf("%w: compose_yaml must be valid UTF-8", ErrComposeInvalidInput)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("%w: invalid YAML syntax: %v", ErrComposeInvalidInput, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fmt.Errorf("%w: compose_yaml has no YAML document", ErrComposeInvalidInput)
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%w: compose_yaml root must be a YAML mapping", ErrComposeInvalidInput)
	}
	if err := checkUniqueMappingKeys(root); err != nil {
		return err
	}

	var servicesNode *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "services" {
			servicesNode = root.Content[i+1]
			break
		}
	}
	if servicesNode == nil || servicesNode.Kind != yaml.MappingNode || len(servicesNode.Content) == 0 {
		return fmt.Errorf("%w: compose_yaml must define a non-empty 'services' mapping", ErrComposeInvalidInput)
	}
	if err := checkUniqueMappingKeys(servicesNode); err != nil {
		return err
	}
	for i := 0; i+1 < len(servicesNode.Content); i += 2 {
		svcName := servicesNode.Content[i].Value
		svcDef := servicesNode.Content[i+1]
		if svcDef.Kind != yaml.MappingNode {
			return fmt.Errorf("%w: service %q must be a YAML mapping", ErrComposeInvalidInput, svcName)
		}
		if err := checkUniqueMappingKeys(svcDef); err != nil {
			return err
		}
	}
	return nil
}

func checkUniqueMappingKeys(n *yaml.Node) error {
	seen := make(map[string]struct{}, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if _, dup := seen[k]; dup {
			return fmt.Errorf("%w: duplicate YAML key %q", ErrComposeInvalidInput, k)
		}
		seen[k] = struct{}{}
	}
	return nil
}

// ValidateEnvContent ensures .env content is valid UTF-8 within size bounds.
func ValidateEnvContent(raw string) error {
	if len(raw) > MaxComposeEnvSize {
		return fmt.Errorf("%w: .env exceeds %d bytes", ErrComposeInvalidInput, MaxComposeEnvSize)
	}
	if !utf8.ValidString(raw) || strings.ContainsRune(raw, '\x00') {
		return fmt.Errorf("%w: .env must be valid UTF-8 without NUL bytes", ErrComposeInvalidInput)
	}
	return nil
}

// MaskEnvContent returns a masked representation of .env (replacing values with
// "********" while preserving keys, comments, and blank lines) plus parsed key names.
func MaskEnvContent(raw string) (string, []string) {
	if raw == "" {
		return "", []string{}
	}
	lines := strings.Split(raw, "\n")
	maskedLines := make([]string, 0, len(lines))
	keys := []string{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			maskedLines = append(maskedLines, line)
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			maskedLines = append(maskedLines, line)
			continue
		}
		keyPart := strings.TrimSpace(line[:eq])
		cleanKey := strings.TrimSpace(strings.TrimPrefix(keyPart, "export "))
		if cleanKey != "" {
			keys = append(keys, cleanKey)
		}
		valPart := strings.TrimSpace(line[eq+1:])
		if valPart == "" {
			maskedLines = append(maskedLines, line[:eq+1])
		} else {
			maskedLines = append(maskedLines, line[:eq+1]+"********")
		}
	}
	return strings.Join(maskedLines, "\n"), keys
}
