// Package domain defines OpsHub 1.0's compilation-free multi-language runtime
// hosting bounded context (PHP, Node.js, Python, Java — Docker + Native hybrid).
package domain

import "errors"

// Language identifies a supported runtime language.
type Language string

const (
	LangPHP    Language = "php"
	LangNode   Language = "node"
	LangPython Language = "python"
	LangJava   Language = "java"
)

// Mode identifies the runtime execution mode (both compilation-free).
type Mode string

const (
	ModeDocker Mode = "docker"
	ModeNative Mode = "native"
)

// InstallStatus tracks the lifecycle of a runtime installation on a server.
type InstallStatus string

const (
	InstallStatusInstalling InstallStatus = "installing"
	InstallStatusInstalled  InstallStatus = "installed"
	InstallStatusFailed     InstallStatus = "failed"
	InstallStatusRemoving   InstallStatus = "removing"
)

// InstanceStatus tracks the lifecycle of a hosted application instance.
type InstanceStatus string

const (
	InstanceStatusRunning  InstanceStatus = "running"
	InstanceStatusStopped  InstanceStatus = "stopped"
	InstanceStatusStarting InstanceStatus = "starting"
	InstanceStatusError    InstanceStatus = "error"
)

// ControlAction identifies an instance lifecycle operation.
type ControlAction string

const (
	ActionStart   ControlAction = "start"
	ActionStop    ControlAction = "stop"
	ActionRestart ControlAction = "restart"
)

var (
	ErrNotFound     = errors.New("runtime: not found")
	ErrConflict     = errors.New("runtime: already exists")
	ErrValidation   = errors.New("runtime: validation failed")
	ErrUnsupported  = errors.New("runtime: unsupported language, version, or mode")
	ErrAgentOffline = errors.New("runtime: target server agent is offline")
)

// ValidationError carries a human-readable validation message and optional structured details.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func (e *ValidationError) Unwrap() error { return ErrValidation }

// VersionSpec describes a single compilation-free runtime version entry.
type VersionSpec struct {
	Version     string `json:"version"`
	LTS         bool   `json:"lts,omitempty"`
	DockerImage string `json:"docker_image"`
	NativeHint  string `json:"native_hint"`
	DefaultPort int    `json:"default_port,omitempty"`
}

// LanguageCatalog describes supported versions and modes for one language.
type LanguageCatalog struct {
	Language          Language      `json:"language"`
	DisplayName       string        `json:"display_name"`
	Modes             []Mode        `json:"modes"`
	Versions          []VersionSpec `json:"versions"`
	DefaultExtensions []string      `json:"default_extensions,omitempty"`
	SupportsPHPIni    bool          `json:"supports_php_ini,omitempty"`
}

// RuntimeCatalog is returned by GET /api/runtimes/catalog.
type RuntimeCatalog struct {
	CompilationFree      bool              `json:"compilation_free"`
	DefaultPHPExtensions []string          `json:"default_php_extensions"`
	Languages            []LanguageCatalog `json:"languages"`
}

// PHPIniConfig holds editable high-frequency PHP runtime parameters.
type PHPIniConfig struct {
	MemoryLimit       string `json:"memory_limit"`
	UploadMaxFilesize string `json:"upload_max_filesize"`
	PostMaxSize       string `json:"post_max_size"`
	MaxExecutionTime  int    `json:"max_execution_time"`
}

// DefaultPHPIniConfig returns safe production defaults for PHP-FPM.
func DefaultPHPIniConfig() PHPIniConfig {
	return PHPIniConfig{
		MemoryLimit:       "256M",
		UploadMaxFilesize: "64M",
		PostMaxSize:       "64M",
		MaxExecutionTime:  60,
	}
}

// RuntimeMeta is stored in runtime_installations.meta_json.
type RuntimeMeta struct {
	DockerImage  string        `json:"docker_image,omitempty"`
	Extensions   []string      `json:"extensions,omitempty"`
	PHPIni       *PHPIniConfig `json:"php_ini,omitempty"`
	FPMPort      int           `json:"fpm_port,omitempty"`
	FPMSocket    string        `json:"fpm_socket,omitempty"`
	SystemdUnit  string        `json:"systemd_unit,omitempty"`
	DetectedFrom string        `json:"detected_from,omitempty"`
	ErrorMessage string        `json:"error_message,omitempty"`
}

// RuntimeInstallation represents an installed or detected language runtime on a server.
type RuntimeInstallation struct {
	ID          string        `json:"id"`
	OrgID       string        `json:"org_id"`
	ServerID    string        `json:"server_id"`
	Language    Language      `json:"language"`
	Version     string        `json:"version"`
	Mode        Mode          `json:"mode"`
	InstallPath string        `json:"install_path"`
	Status      InstallStatus `json:"status"`
	Meta        RuntimeMeta   `json:"meta"`
	CreatedAt   int64         `json:"created_at"`
	UpdatedAt   int64         `json:"updated_at"`
}

// AppInstance represents a hosted PHP / Node.js / Python / Java workload.
// Secrets in Env are persisted encrypted in app_instances.env_enc using AEAD + AAD.
type AppInstance struct {
	ID               string            `json:"id"`
	OrgID            string            `json:"org_id"`
	ServerID         string            `json:"server_id"`
	Name             string            `json:"name"`
	Language         Language          `json:"language"`
	RuntimeVersion   string            `json:"runtime_version"`
	Mode             Mode              `json:"mode"`
	RootDir          string            `json:"root_dir"`
	StartArgv        []string          `json:"start_argv"`
	Port             int               `json:"port"`
	Env              map[string]string `json:"-"`
	EnvKeys          []string          `json:"env_keys"`
	RunAsUser        string            `json:"run_as_user"`
	AutoRestart      bool              `json:"auto_restart"`
	Status           InstanceStatus    `json:"status"`
	PIDOrContainerID string            `json:"pid_or_container_id"`
	UpstreamTarget   string            `json:"upstream_target,omitempty"`
	Revision         int64             `json:"revision"`
	KeyVersion       int               `json:"key_version"`
	CreatedAt        int64             `json:"created_at"`
	UpdatedAt        int64             `json:"updated_at"`
}

// DetectedRuntime describes a pre-existing runtime discovered on a host.
type DetectedRuntime struct {
	Language    Language    `json:"language"`
	Version     string      `json:"version"`
	Mode        Mode        `json:"mode"`
	InstallPath string      `json:"install_path"`
	Meta        RuntimeMeta `json:"meta"`
}

// InstallPlan describes the compilation-free commands/paths for installing a runtime.
type InstallPlan struct {
	Language    Language
	Version     string
	Mode        Mode
	InstallPath string
	DockerImage string
	ArgvSteps   [][]string
	Meta        RuntimeMeta
}

// DockerSpec describes the exact container specification for a Docker-mode AppInstance.
type DockerSpec struct {
	ContainerName string
	Image         string
	WorkDir       string
	EnvFilePath   string
	Mounts        []string
	PortBindings  []string
	RunArgv       []string // Full `docker run ...` argv (never shell-interpolated)
}
