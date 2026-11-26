package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"opshub/internal/modules/runtime/domain"
)

const defaultOrgID = "default"

// Service implements application use cases for multi-language runtime hosting.
type Service struct {
	provider domain.RuntimeProvider
	repo     domain.Repository
	exec     domain.HostExecutor
}

// NewService creates a Runtime application service.
func NewService(provider domain.RuntimeProvider, repo domain.Repository, exec domain.HostExecutor) *Service {
	if provider == nil {
		provider = domain.NewHybridRuntimeProvider()
	}
	return &Service{
		provider: provider,
		repo:     repo,
		exec:     exec,
	}
}

func newID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func normOrg(orgID string) string {
	if strings.TrimSpace(orgID) == "" {
		return defaultOrgID
	}
	return orgID
}

// Catalog returns the supported compilation-free multi-language runtime catalog.
func (s *Service) Catalog() domain.RuntimeCatalog {
	return s.provider.Catalog()
}

// ListInstallations returns installed/detected runtimes on a server.
func (s *Service) ListInstallations(ctx context.Context, orgID, serverID string) ([]*domain.RuntimeInstallation, error) {
	if strings.TrimSpace(serverID) == "" {
		return nil, &domain.ValidationError{Field: "server_id", Message: "server_id is required"}
	}
	return s.repo.ListInstallations(ctx, normOrg(orgID), serverID)
}

// InstallRuntimeInput holds parameters for POST /api/servers/{id}/runtimes/install.
type InstallRuntimeInput struct {
	Language domain.Language `json:"language"`
	Version  string          `json:"version"`
	Mode     domain.Mode     `json:"mode"`
}

// InstallRuntime plans and executes a compilation-free runtime installation on serverID.
func (s *Service) InstallRuntime(ctx context.Context, orgID, serverID string, in InstallRuntimeInput) (*domain.RuntimeInstallation, error) {
	if strings.TrimSpace(serverID) == "" {
		return nil, &domain.ValidationError{Field: "server_id", Message: "server_id is required"}
	}
	plan, err := s.provider.InstallPlan(in.Language, strings.TrimSpace(in.Version), in.Mode)
	if err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	inst := &domain.RuntimeInstallation{
		ID:          newID("rt"),
		OrgID:       normOrg(orgID),
		ServerID:    serverID,
		Language:    plan.Language,
		Version:     plan.Version,
		Mode:        plan.Mode,
		InstallPath: plan.InstallPath,
		Status:      domain.InstallStatusInstalling,
		Meta:        plan.Meta,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if s.exec != nil && s.exec.IsOnline(serverID) {
		if err := s.repo.UpsertInstallation(ctx, inst); err != nil {
			return nil, err
		}
		var stepErr error
		for _, argv := range plan.ArgvSteps {
			// Offline / air-gapped resilience: if the Docker image is already present
			// locally, skip `docker pull` so installations succeed without internet access.
			if plan.Mode == domain.ModeDocker && len(argv) >= 3 && argv[0] == "docker" && argv[1] == "pull" {
				if inspectOut, inspectErr := s.exec.Exec(ctx, serverID, []string{"docker", "image", "inspect", argv[2]}, 30*time.Second); inspectErr == nil && inspectOut != nil && inspectOut.ExitCode == 0 {
					continue
				}
			}
			out, err := s.exec.Exec(ctx, serverID, argv, 5*time.Minute)
			if err != nil {
				stepErr = err
				break
			}
			if out != nil && out.ExitCode != 0 {
				msg := strings.TrimSpace(out.Stderr)
				if msg == "" {
					msg = strings.TrimSpace(out.Stdout)
				}
				stepErr = fmt.Errorf("command %s exited with %d: %s", argv[0], out.ExitCode, msg)
				break
			}
		}
		if stepErr == nil && plan.Language == domain.LangPHP && plan.Meta.PHPIni != nil {
			iniPath := s.provider.PHPIniHostPath(inst)
			if iniText, rerr := s.provider.RenderPHPIni(*plan.Meta.PHPIni); rerr == nil {
				_ = s.exec.MkdirAll(ctx, serverID, path.Dir(iniPath))
				_ = s.exec.WriteFile(ctx, serverID, iniPath, []byte(iniText), 0o644)
			}
		}
		if stepErr != nil {
			inst.Status = domain.InstallStatusFailed
			inst.Meta.ErrorMessage = stepErr.Error()
			inst.UpdatedAt = time.Now().Unix()
			_ = s.repo.UpsertInstallation(ctx, inst)
			return inst, stepErr
		}
	}

	inst.Status = domain.InstallStatusInstalled
	inst.Meta.ErrorMessage = ""
	inst.UpdatedAt = time.Now().Unix()
	if err := s.repo.UpsertInstallation(ctx, inst); err != nil {
		return nil, err
	}
	return inst, nil
}

// DeleteInstallation removes a runtime installation record from serverID.
func (s *Service) DeleteInstallation(ctx context.Context, orgID, serverID, rid string) error {
	if strings.TrimSpace(serverID) == "" || strings.TrimSpace(rid) == "" {
		return &domain.ValidationError{Field: "id", Message: "server_id and runtime id are required"}
	}
	return s.repo.DeleteInstallation(ctx, normOrg(orgID), serverID, rid)
}

var (
	nodeVerRe   = regexp.MustCompile(`v?(\d+)\.(\d+)\.(\d+)`)
	pyVerRe     = regexp.MustCompile(`Python\s+(\d+\.\d+)`)
	phpCLIVerRe = regexp.MustCompile(`PHP\s+(\d+\.\d+)`)
	javaVerRe   = regexp.MustCompile(`version\s+"(?:1\.)?(\d+)`)
	phpImgVerRe = regexp.MustCompile(`^php:(\d+\.\d+)-fpm`)
	nodeImgRe   = regexp.MustCompile(`^node:(\d+)`)
	pyImgRe     = regexp.MustCompile(`^python:(\d+\.\d+)`)
	javaImgRe   = regexp.MustCompile(`^eclipse-temurin:(\d+)`)
)

// DetectRuntimes probes a connected server for installed native and Docker runtimes
// and upserts discovered entries into runtime_installations.
func (s *Service) DetectRuntimes(ctx context.Context, orgID, serverID string) ([]*domain.RuntimeInstallation, error) {
	if strings.TrimSpace(serverID) == "" {
		return nil, &domain.ValidationError{Field: "server_id", Message: "server_id is required"}
	}
	if s.exec == nil || !s.exec.IsOnline(serverID) {
		return nil, domain.ErrAgentOffline
	}
	org := normOrg(orgID)
	var discovered []domain.DetectedRuntime

	// 1. Detect native PHP-FPM services (Debian/Ubuntu versioned units + RHEL/Rocky/Alma/Fedora php-fpm.service).
	for _, ver := range []string{"7.4", "8.0", "8.1", "8.2", "8.3", "8.4"} {
		unit := fmt.Sprintf("php%s-fpm", ver)
		out, err := s.exec.Exec(ctx, serverID, []string{"systemctl", "list-unit-files", unit + ".service", "--no-legend"}, 10*time.Second)
		if err == nil && out != nil && out.ExitCode == 0 && strings.Contains(out.Stdout, unit) {
			defIni := domain.DefaultPHPIniConfig()
			discovered = append(discovered, domain.DetectedRuntime{
				Language:    domain.LangPHP,
				Version:     ver,
				Mode:        domain.ModeNative,
				InstallPath: fmt.Sprintf("/etc/php/%s/fpm", ver),
				Meta: domain.RuntimeMeta{
					SystemdUnit:  unit,
					FPMSocket:    fmt.Sprintf("/run/php/php%s-fpm.sock", ver),
					PHPIni:       &defIni,
					DetectedFrom: "systemd-package",
				},
			})
		}
	}
	if out, err := s.exec.Exec(ctx, serverID, []string{"systemctl", "list-unit-files", "php-fpm.service", "--no-legend"}, 10*time.Second); err == nil && out != nil && out.ExitCode == 0 && strings.Contains(out.Stdout, "php-fpm") {
		ver := ""
		for _, probe := range [][]string{{"php-fpm", "-v"}, {"php", "-v"}} {
			if vout, verr := s.exec.Exec(ctx, serverID, probe, 10*time.Second); verr == nil && vout != nil && vout.ExitCode == 0 {
				if m := phpCLIVerRe.FindStringSubmatch(vout.Stdout + " " + vout.Stderr); m != nil {
					ver = m[1]
					break
				}
			}
		}
		if ver != "" {
			defIni := domain.DefaultPHPIniConfig()
			discovered = append(discovered, domain.DetectedRuntime{
				Language:    domain.LangPHP,
				Version:     ver,
				Mode:        domain.ModeNative,
				InstallPath: "/etc/php-fpm.d",
				Meta: domain.RuntimeMeta{
					SystemdUnit:  "php-fpm",
					FPMSocket:    "/run/php-fpm/www.sock",
					PHPIni:       &defIni,
					DetectedFrom: "systemd-package",
				},
			})
		}
	}

	// 2. Detect native Node.js.
	if out, err := s.exec.Exec(ctx, serverID, []string{"node", "--version"}, 10*time.Second); err == nil && out != nil && out.ExitCode == 0 {
		if m := nodeVerRe.FindStringSubmatch(out.Stdout); m != nil {
			discovered = append(discovered, domain.DetectedRuntime{
				Language:    domain.LangNode,
				Version:     m[1],
				Mode:        domain.ModeNative,
				InstallPath: "/usr/bin/node",
				Meta:        domain.RuntimeMeta{DetectedFrom: "system-binary"},
			})
		}
	}

	// 3. Detect native Python.
	if out, err := s.exec.Exec(ctx, serverID, []string{"python3", "--version"}, 10*time.Second); err == nil && out != nil && out.ExitCode == 0 {
		if m := pyVerRe.FindStringSubmatch(out.Stdout + " " + out.Stderr); m != nil {
			discovered = append(discovered, domain.DetectedRuntime{
				Language:    domain.LangPython,
				Version:     m[1],
				Mode:        domain.ModeNative,
				InstallPath: "/usr/bin/python3",
				Meta:        domain.RuntimeMeta{DetectedFrom: "system-binary"},
			})
		}
	}

	// 4. Detect native Java.
	if out, err := s.exec.Exec(ctx, serverID, []string{"java", "-version"}, 10*time.Second); err == nil && out != nil && out.ExitCode == 0 {
		if m := javaVerRe.FindStringSubmatch(out.Stdout + " " + out.Stderr); m != nil {
			discovered = append(discovered, domain.DetectedRuntime{
				Language:    domain.LangJava,
				Version:     m[1],
				Mode:        domain.ModeNative,
				InstallPath: "/usr/bin/java",
				Meta:        domain.RuntimeMeta{DetectedFrom: "system-binary"},
			})
		}
	}

	// 5. Detect local Docker runtime images.
	if out, err := s.exec.Exec(ctx, serverID, []string{"docker", "images", "--format", "{{.Repository}}:{{.Tag}}"}, 15*time.Second); err == nil && out != nil && out.ExitCode == 0 {
		for _, line := range strings.Split(out.Stdout, "\n") {
			img := strings.TrimSpace(line)
			if img == "" {
				continue
			}
			switch {
			case phpImgVerRe.MatchString(img):
				ver := phpImgVerRe.FindStringSubmatch(img)[1]
				defIni := domain.DefaultPHPIniConfig()
				discovered = append(discovered, domain.DetectedRuntime{
					Language:    domain.LangPHP,
					Version:     ver,
					Mode:        domain.ModeDocker,
					InstallPath: img,
					Meta:        domain.RuntimeMeta{DockerImage: img, PHPIni: &defIni, DetectedFrom: "docker-image"},
				})
			case nodeImgRe.MatchString(img):
				ver := nodeImgRe.FindStringSubmatch(img)[1]
				discovered = append(discovered, domain.DetectedRuntime{
					Language:    domain.LangNode,
					Version:     ver,
					Mode:        domain.ModeDocker,
					InstallPath: img,
					Meta:        domain.RuntimeMeta{DockerImage: img, DetectedFrom: "docker-image"},
				})
			case pyImgRe.MatchString(img):
				ver := pyImgRe.FindStringSubmatch(img)[1]
				discovered = append(discovered, domain.DetectedRuntime{
					Language:    domain.LangPython,
					Version:     ver,
					Mode:        domain.ModeDocker,
					InstallPath: img,
					Meta:        domain.RuntimeMeta{DockerImage: img, DetectedFrom: "docker-image"},
				})
			case javaImgRe.MatchString(img):
				ver := javaImgRe.FindStringSubmatch(img)[1]
				discovered = append(discovered, domain.DetectedRuntime{
					Language:    domain.LangJava,
					Version:     ver,
					Mode:        domain.ModeDocker,
					InstallPath: img,
					Meta:        domain.RuntimeMeta{DockerImage: img, DetectedFrom: "docker-image"},
				})
			}
		}
	}

	now := time.Now().Unix()
	for _, d := range discovered {
		rec := &domain.RuntimeInstallation{
			ID:          newID("rt"),
			OrgID:       org,
			ServerID:    serverID,
			Language:    d.Language,
			Version:     d.Version,
			Mode:        d.Mode,
			InstallPath: d.InstallPath,
			Status:      domain.InstallStatusInstalled,
			Meta:        d.Meta,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := s.repo.UpsertInstallation(ctx, rec); err != nil {
			return nil, err
		}
	}
	return s.repo.ListInstallations(ctx, org, serverID)
}

// GetPHPIni returns the editable PHP-FPM ini parameters for a PHP runtime installation.
func (s *Service) GetPHPIni(ctx context.Context, orgID, serverID, rid string) (domain.PHPIniConfig, string, error) {
	inst, err := s.repo.GetInstallation(ctx, normOrg(orgID), rid)
	if err != nil {
		return domain.PHPIniConfig{}, "", err
	}
	if inst.ServerID != serverID {
		return domain.PHPIniConfig{}, "", domain.ErrNotFound
	}
	if inst.Language != domain.LangPHP {
		return domain.PHPIniConfig{}, "", &domain.ValidationError{Field: "language", Message: "php.ini is only supported for php runtimes"}
	}
	iniPath := s.provider.PHPIniHostPath(inst)
	if s.exec != nil && s.exec.IsOnline(serverID) {
		if raw, ok, rerr := s.exec.ReadFile(ctx, serverID, iniPath); rerr == nil && ok {
			return s.provider.ParsePHPIni(string(raw)), iniPath, nil
		}
	}
	if inst.Meta.PHPIni != nil {
		return *inst.Meta.PHPIni, iniPath, nil
	}
	return domain.DefaultPHPIniConfig(), iniPath, nil
}

// UpdatePHPIni validates, persists, writes, and reloads editable PHP-FPM parameters.
func (s *Service) UpdatePHPIni(ctx context.Context, orgID, serverID, rid string, cfg domain.PHPIniConfig) (domain.PHPIniConfig, string, error) {
	inst, err := s.repo.GetInstallation(ctx, normOrg(orgID), rid)
	if err != nil {
		return domain.PHPIniConfig{}, "", err
	}
	if inst.ServerID != serverID {
		return domain.PHPIniConfig{}, "", domain.ErrNotFound
	}
	if inst.Language != domain.LangPHP {
		return domain.PHPIniConfig{}, "", &domain.ValidationError{Field: "language", Message: "php.ini is only supported for php runtimes"}
	}
	rendered, err := s.provider.RenderPHPIni(cfg)
	if err != nil {
		return domain.PHPIniConfig{}, "", err
	}
	iniPath := s.provider.PHPIniHostPath(inst)
	if s.exec != nil && s.exec.IsOnline(serverID) {
		if err := s.exec.MkdirAll(ctx, serverID, path.Dir(iniPath)); err != nil {
			return domain.PHPIniConfig{}, iniPath, err
		}
		if err := s.exec.WriteFile(ctx, serverID, iniPath, []byte(rendered), 0o644); err != nil {
			return domain.PHPIniConfig{}, iniPath, err
		}
		// Reload FPM gracefully.
		if inst.Mode == domain.ModeNative {
			unit := inst.Meta.SystemdUnit
			if unit == "" {
				unit = fmt.Sprintf("php%s-fpm", inst.Version)
			}
			_, _ = s.exec.Exec(ctx, serverID, []string{"systemctl", "reload", unit}, 20*time.Second)
		} else {
			// Reload any running docker PHP instances matching this version.
			if apps, lerr := s.repo.ListInstances(ctx, normOrg(orgID), domain.InstanceFilter{ServerID: serverID, Language: domain.LangPHP}); lerr == nil {
				for _, appInst := range apps {
					if appInst.Mode == domain.ModeDocker && appInst.RuntimeVersion == inst.Version && appInst.Status == domain.InstanceStatusRunning {
						cname := s.provider.DockerContainerName(appInst)
						_, _ = s.exec.Exec(ctx, serverID, []string{"docker", "kill", "-s", "USR2", cname}, 15*time.Second)
					}
				}
			}
		}
	}
	cfgCopy := cfg
	inst.Meta.PHPIni = &cfgCopy
	inst.UpdatedAt = time.Now().Unix()
	if err := s.repo.UpsertInstallation(ctx, inst); err != nil {
		return domain.PHPIniConfig{}, iniPath, err
	}
	return cfg, iniPath, nil
}

// CreateInstanceInput holds parameters for POST /api/runtimes/instances.
type CreateInstanceInput struct {
	ServerID       string            `json:"server_id"`
	Name           string            `json:"name"`
	Language       domain.Language   `json:"language"`
	RuntimeVersion string            `json:"runtime_version"`
	Mode           domain.Mode       `json:"mode"`
	RootDir        string            `json:"root_dir"`
	StartArgv      []string          `json:"start_argv"`
	Port           int               `json:"port"`
	Env            map[string]string `json:"env,omitempty"`
	RunAsUser      string            `json:"run_as_user,omitempty"`
	AutoRestart    *bool             `json:"auto_restart,omitempty"`
}

// UpdateInstanceInput holds partial patch fields for PATCH /api/runtimes/instances/{iid}.
type UpdateInstanceInput struct {
	Name           *string           `json:"name,omitempty"`
	RuntimeVersion *string           `json:"runtime_version,omitempty"`
	Mode           *domain.Mode      `json:"mode,omitempty"`
	RootDir        *string           `json:"root_dir,omitempty"`
	StartArgv      *[]string         `json:"start_argv,omitempty"`
	Port           *int              `json:"port,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	ClearEnv       bool              `json:"clear_env,omitempty"`
	RunAsUser      *string           `json:"run_as_user,omitempty"`
	AutoRestart    *bool             `json:"auto_restart,omitempty"`
}

func (s *Service) attachUpstream(inst *domain.AppInstance) {
	if inst == nil {
		return
	}
	if target, err := s.provider.UpstreamTarget(inst); err == nil {
		inst.UpstreamTarget = target
	}
}

// ListInstances returns app instances filtered by server_id and/or language.
func (s *Service) ListInstances(ctx context.Context, orgID string, filter domain.InstanceFilter) ([]*domain.AppInstance, error) {
	if filter.Language != "" {
		if err := domain.ValidateLanguage(filter.Language); err != nil {
			return nil, err
		}
	}
	items, err := s.repo.ListInstances(ctx, normOrg(orgID), filter)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		s.attachUpstream(it)
	}
	return items, nil
}

// GetInstance returns a single app instance with its computed upstream target.
func (s *Service) GetInstance(ctx context.Context, orgID, id string) (*domain.AppInstance, error) {
	inst, err := s.repo.GetInstance(ctx, normOrg(orgID), id)
	if err != nil {
		return nil, err
	}
	s.attachUpstream(inst)
	return inst, nil
}

// UpstreamTargetForInstance resolves the Nginx upstream target for an app instance ID.
func (s *Service) UpstreamTargetForInstance(ctx context.Context, orgID, id string) (*domain.AppInstance, string, error) {
	inst, err := s.repo.GetInstance(ctx, normOrg(orgID), id)
	if err != nil {
		return nil, "", err
	}
	target, err := s.provider.UpstreamTarget(inst)
	if err != nil {
		return nil, "", err
	}
	inst.UpstreamTarget = target
	return inst, target, nil
}

// CreateInstance validates and creates a new hosted application instance.
func (s *Service) CreateInstance(ctx context.Context, orgID string, in CreateInstanceInput) (*domain.AppInstance, error) {
	if strings.TrimSpace(in.ServerID) == "" {
		return nil, &domain.ValidationError{Field: "server_id", Message: "server_id is required"}
	}
	autoRestart := true
	if in.AutoRestart != nil {
		autoRestart = *in.AutoRestart
	}
	port := in.Port
	if in.Language == domain.LangPHP && in.Mode == domain.ModeDocker && port == 0 {
		port = 9000
	}
	now := time.Now().Unix()
	inst := &domain.AppInstance{
		ID:             newID("app"),
		OrgID:          normOrg(orgID),
		ServerID:       strings.TrimSpace(in.ServerID),
		Name:           in.Name,
		Language:       in.Language,
		RuntimeVersion: strings.TrimSpace(in.RuntimeVersion),
		Mode:           in.Mode,
		RootDir:        in.RootDir,
		StartArgv:      append([]string(nil), in.StartArgv...),
		Port:           port,
		Env:            in.Env,
		EnvKeys:        domain.SortedEnvKeys(in.Env),
		RunAsUser:      in.RunAsUser,
		AutoRestart:    autoRestart,
		Status:         domain.InstanceStatusStopped,
		Revision:       1,
		KeyVersion:     1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if inst.StartArgv == nil {
		inst.StartArgv = []string{}
	}
	if err := domain.ValidateAppInstance(inst); err != nil {
		return nil, err
	}
	if !s.provider.Supported(inst.Language, inst.RuntimeVersion, inst.Mode) {
		return nil, fmt.Errorf("%w: %s %s (%s)", domain.ErrUnsupported, inst.Language, inst.RuntimeVersion, inst.Mode)
	}
	if err := s.repo.CreateInstance(ctx, inst); err != nil {
		return nil, err
	}
	s.attachUpstream(inst)
	return inst, nil
}

// UpdateInstance applies partial changes to an app instance, incrementing revision for AAD re-binding.
func (s *Service) UpdateInstance(ctx context.Context, orgID, id string, in UpdateInstanceInput) (*domain.AppInstance, error) {
	inst, err := s.repo.GetInstance(ctx, normOrg(orgID), id)
	if err != nil {
		return nil, err
	}
	if in.Name != nil {
		inst.Name = *in.Name
	}
	if in.RuntimeVersion != nil {
		inst.RuntimeVersion = strings.TrimSpace(*in.RuntimeVersion)
	}
	if in.Mode != nil {
		inst.Mode = *in.Mode
	}
	if in.RootDir != nil {
		inst.RootDir = *in.RootDir
	}
	if in.StartArgv != nil {
		inst.StartArgv = append([]string(nil), (*in.StartArgv)...)
	}
	if in.Port != nil {
		inst.Port = *in.Port
	}
	if in.RunAsUser != nil {
		inst.RunAsUser = *in.RunAsUser
	}
	if in.AutoRestart != nil {
		inst.AutoRestart = *in.AutoRestart
	}
	if in.ClearEnv {
		inst.Env = map[string]string{}
	} else if in.Env != nil {
		inst.Env = in.Env
	}
	inst.EnvKeys = domain.SortedEnvKeys(inst.Env)
	inst.Revision++
	inst.UpdatedAt = time.Now().Unix()

	if err := domain.ValidateAppInstance(inst); err != nil {
		return nil, err
	}
	if !s.provider.Supported(inst.Language, inst.RuntimeVersion, inst.Mode) {
		return nil, fmt.Errorf("%w: %s %s (%s)", domain.ErrUnsupported, inst.Language, inst.RuntimeVersion, inst.Mode)
	}
	if err := s.repo.UpdateInstance(ctx, inst); err != nil {
		return nil, err
	}
	s.attachUpstream(inst)
	return inst, nil
}

// DeleteInstance stops the instance on the target host (if connected) and deletes its record.
func (s *Service) DeleteInstance(ctx context.Context, orgID, id string) error {
	inst, err := s.repo.GetInstance(ctx, normOrg(orgID), id)
	if err != nil {
		return err
	}
	if s.exec != nil && s.exec.IsOnline(inst.ServerID) {
		envFile := envFilePathFor(inst)
		if inst.Mode == domain.ModeDocker {
			cname := s.provider.DockerContainerName(inst)
			_, _ = s.exec.Exec(ctx, inst.ServerID, []string{"docker", "rm", "-f", cname}, 30*time.Second)
		} else if inst.Language != domain.LangPHP {
			unit := s.provider.SystemdUnitName(inst)
			_, _ = s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", "disable", "--now", unit}, 30*time.Second)
			_ = s.exec.Remove(ctx, inst.ServerID, "/etc/systemd/system/"+unit)
			_, _ = s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", "daemon-reload"}, 20*time.Second)
		}
		_ = s.exec.Remove(ctx, inst.ServerID, envFile)
	}
	return s.repo.DeleteInstance(ctx, normOrg(orgID), id)
}

func envFilePathFor(inst *domain.AppInstance) string {
	return fmt.Sprintf("/opt/opshub/runtimes/env/%s.env", inst.ID)
}

// ControlInstance executes start, stop, or restart on the target server via direct argv (zero shell interpolation).
func (s *Service) ControlInstance(ctx context.Context, orgID, id string, action domain.ControlAction) (*domain.AppInstance, error) {
	switch action {
	case domain.ActionStart, domain.ActionStop, domain.ActionRestart:
	default:
		return nil, &domain.ValidationError{Field: "action", Message: "action must be start, stop, or restart"}
	}
	inst, err := s.repo.GetInstance(ctx, normOrg(orgID), id)
	if err != nil {
		return nil, err
	}
	if s.exec == nil || !s.exec.IsOnline(inst.ServerID) {
		return nil, domain.ErrAgentOffline
	}

	if inst.Mode == domain.ModeDocker {
		if err := s.controlDockerInstance(ctx, inst, action); err != nil {
			_ = s.repo.UpdateInstanceRuntimeState(ctx, inst.OrgID, inst.ID, domain.InstanceStatusError, inst.PIDOrContainerID)
			return nil, err
		}
	} else {
		if err := s.controlNativeInstance(ctx, inst, action); err != nil {
			_ = s.repo.UpdateInstanceRuntimeState(ctx, inst.OrgID, inst.ID, domain.InstanceStatusError, inst.PIDOrContainerID)
			return nil, err
		}
	}

	if err := s.repo.UpdateInstanceRuntimeState(ctx, inst.OrgID, inst.ID, inst.Status, inst.PIDOrContainerID); err != nil {
		return nil, err
	}
	s.attachUpstream(inst)
	return inst, nil
}

func (s *Service) controlDockerInstance(ctx context.Context, inst *domain.AppInstance, action domain.ControlAction) error {
	cname := s.provider.DockerContainerName(inst)
	switch action {
	case domain.ActionStop:
		out, err := s.exec.Exec(ctx, inst.ServerID, []string{"docker", "stop", cname}, 30*time.Second)
		if err != nil {
			return err
		}
		if out != nil && out.ExitCode != 0 && !strings.Contains(strings.ToLower(out.Stderr), "no such container") {
			return fmt.Errorf("docker stop failed: %s", strings.TrimSpace(out.Stderr))
		}
		inst.Status = domain.InstanceStatusStopped
		return nil
	case domain.ActionStart, domain.ActionRestart:
		envFile := envFilePathFor(inst)
		envContent, err := s.provider.RenderEnvFile(inst.Env)
		if err != nil {
			return err
		}
		if err := s.exec.MkdirAll(ctx, inst.ServerID, path.Dir(envFile)); err != nil {
			return err
		}
		if err := s.exec.WriteFile(ctx, inst.ServerID, envFile, []byte(envContent), 0o600); err != nil {
			return err
		}
		spec, err := s.provider.BuildDockerSpec(inst, envFile)
		if err != nil {
			return err
		}
		// Remove any stopped/stale container with the same name before starting fresh spec.
		_, _ = s.exec.Exec(ctx, inst.ServerID, []string{"docker", "rm", "-f", cname}, 30*time.Second)
		out, err := s.exec.Exec(ctx, inst.ServerID, spec.RunArgv, 60*time.Second)
		if err != nil {
			return err
		}
		if out == nil || out.ExitCode != 0 {
			msg := ""
			if out != nil {
				msg = strings.TrimSpace(out.Stderr)
			}
			return fmt.Errorf("docker run failed: %s", msg)
		}
		cid := strings.TrimSpace(out.Stdout)
		if len(cid) > 12 {
			cid = cid[:12]
		}
		if cid == "" {
			cid = cname
		}
		inst.PIDOrContainerID = cid
		inst.Status = domain.InstanceStatusRunning
		return nil
	}
	return errors.New("unsupported action")
}

func (s *Service) controlNativeInstance(ctx context.Context, inst *domain.AppInstance, action domain.ControlAction) error {
	if inst.Language == domain.LangPHP {
		unit := fmt.Sprintf("php%s-fpm", inst.RuntimeVersion)
		out, err := s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", string(action), unit}, 30*time.Second)
		if err != nil {
			return err
		}
		if out != nil && out.ExitCode != 0 {
			return fmt.Errorf("systemctl %s %s failed: %s", action, unit, strings.TrimSpace(out.Stderr))
		}
		if action == domain.ActionStop {
			inst.Status = domain.InstanceStatusStopped
			inst.PIDOrContainerID = ""
		} else {
			inst.Status = domain.InstanceStatusRunning
			if pidOut, perr := s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", "show", "-p", "MainPID", "--value", unit}, 10*time.Second); perr == nil && pidOut != nil {
				inst.PIDOrContainerID = strings.TrimSpace(pidOut.Stdout)
			}
		}
		return nil
	}

	unit := s.provider.SystemdUnitName(inst)
	if action == domain.ActionStart || action == domain.ActionRestart {
		envFile := envFilePathFor(inst)
		envContent, err := s.provider.RenderEnvFile(inst.Env)
		if err != nil {
			return err
		}
		if err := s.exec.MkdirAll(ctx, inst.ServerID, path.Dir(envFile)); err != nil {
			return err
		}
		if err := s.exec.WriteFile(ctx, inst.ServerID, envFile, []byte(envContent), 0o600); err != nil {
			return err
		}
		unitBody, err := s.provider.BuildSystemdUnit(inst, envFile)
		if err != nil {
			return err
		}
		if err := s.exec.WriteFile(ctx, inst.ServerID, "/etc/systemd/system/"+unit, []byte(unitBody), 0o644); err != nil {
			return err
		}
		if out, err := s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", "daemon-reload"}, 20*time.Second); err != nil {
			return err
		} else if out != nil && out.ExitCode != 0 {
			return fmt.Errorf("systemctl daemon-reload failed: %s", strings.TrimSpace(out.Stderr))
		}
		if inst.AutoRestart {
			_, _ = s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", "enable", unit}, 15*time.Second)
		}
	}

	out, err := s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", string(action), unit}, 30*time.Second)
	if err != nil {
		return err
	}
	if out != nil && out.ExitCode != 0 {
		return fmt.Errorf("systemctl %s %s failed: %s", action, unit, strings.TrimSpace(out.Stderr))
	}
	if action == domain.ActionStop {
		inst.Status = domain.InstanceStatusStopped
		inst.PIDOrContainerID = ""
		return nil
	}
	inst.Status = domain.InstanceStatusRunning
	if pidOut, perr := s.exec.Exec(ctx, inst.ServerID, []string{"systemctl", "show", "-p", "MainPID", "--value", unit}, 10*time.Second); perr == nil && pidOut != nil {
		inst.PIDOrContainerID = strings.TrimSpace(pidOut.Stdout)
	}
	return nil
}

// InstanceLogs retrieves recent stdout/stderr logs from Docker or systemd journalctl.
func (s *Service) InstanceLogs(ctx context.Context, orgID, id string, lines int) (string, error) {
	if lines <= 0 || lines > 2000 {
		lines = 200
	}
	inst, err := s.repo.GetInstance(ctx, normOrg(orgID), id)
	if err != nil {
		return "", err
	}
	if s.exec == nil || !s.exec.IsOnline(inst.ServerID) {
		return "", domain.ErrAgentOffline
	}
	var argv []string
	if inst.Mode == domain.ModeDocker {
		argv = []string{"docker", "logs", "--tail", strconv.Itoa(lines), s.provider.DockerContainerName(inst)}
	} else {
		unit := s.provider.SystemdUnitName(inst)
		if inst.Language == domain.LangPHP {
			unit = fmt.Sprintf("php%s-fpm", inst.RuntimeVersion)
		}
		argv = []string{"journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager"}
	}
	out, err := s.exec.Exec(ctx, inst.ServerID, argv, 20*time.Second)
	if err != nil {
		return "", err
	}
	if out == nil {
		return "", nil
	}
	if out.Stdout != "" && out.Stderr != "" {
		return out.Stdout + "\n" + out.Stderr, nil
	}
	if out.Stdout != "" {
		return out.Stdout, nil
	}
	return out.Stderr, nil
}
