package domain

import (
	"fmt"
	"path"
	"strconv"
	"strings"
)

// RuntimeProvider defines the port for compilation-free multi-language runtime
// catalog resolution, installation planning, container/systemd spec generation,
// PHP configuration rendering, and Nginx upstream target resolution.
type RuntimeProvider interface {
	Catalog() RuntimeCatalog
	Supported(lang Language, version string, mode Mode) bool
	InstallPlan(lang Language, version string, mode Mode) (*InstallPlan, error)
	UpstreamTarget(inst *AppInstance) (string, error)
	BuildDockerSpec(inst *AppInstance, envFilePath string) (*DockerSpec, error)
	BuildSystemdUnit(inst *AppInstance, envFilePath string) (string, error)
	RenderEnvFile(env map[string]string) (string, error)
	RenderPHPIni(cfg PHPIniConfig) (string, error)
	ParsePHPIni(raw string) PHPIniConfig
	PHPIniHostPath(inst *RuntimeInstallation) string
	SystemdUnitName(inst *AppInstance) string
	DockerContainerName(inst *AppInstance) string
}

// HybridRuntimeProvider is OpsHub 1.0's default compilation-free RuntimeProvider
// supporting Docker standard multi-version images and precompiled/system-package native mode.
type HybridRuntimeProvider struct {
	catalog RuntimeCatalog
}

// DefaultPHPExtensions lists the common extensions bundled in OpsHub's standard PHP-FPM runtime catalog.
var DefaultPHPExtensions = []string{
	"pdo_mysql",
	"mysqli",
	"redis",
	"gd",
	"mbstring",
	"curl",
	"zip",
	"opcache",
	"intl",
	"bcmath",
}

// NewHybridRuntimeProvider constructs the standard compilation-free RuntimeProvider.
func NewHybridRuntimeProvider() *HybridRuntimeProvider {
	exts := append([]string(nil), DefaultPHPExtensions...)
	cat := RuntimeCatalog{
		CompilationFree:      true,
		DefaultPHPExtensions: exts,
		Languages: []LanguageCatalog{
			{
				Language:          LangPHP,
				DisplayName:       "PHP-FPM",
				Modes:             []Mode{ModeDocker, ModeNative},
				DefaultExtensions: append([]string(nil), DefaultPHPExtensions...),
				SupportsPHPIni:    true,
				Versions: []VersionSpec{
					{Version: "7.4", DockerImage: "php:7.4-fpm-alpine", NativeHint: "apt Sury / dnf Remi php7.4-fpm", DefaultPort: 9074},
					{Version: "8.1", DockerImage: "php:8.1-fpm-alpine", NativeHint: "apt Sury / dnf Remi php8.1-fpm", DefaultPort: 9081},
					{Version: "8.2", DockerImage: "php:8.2-fpm-alpine", NativeHint: "apt Sury / dnf Remi php8.2-fpm", DefaultPort: 9082},
					{Version: "8.3", LTS: true, DockerImage: "php:8.3-fpm-alpine", NativeHint: "apt Sury / dnf Remi php8.3-fpm", DefaultPort: 9083},
					{Version: "8.4", DockerImage: "php:8.4-fpm-alpine", NativeHint: "apt Sury / dnf Remi php8.4-fpm", DefaultPort: 9084},
				},
			},
			{
				Language:    LangNode,
				DisplayName: "Node.js",
				Modes:       []Mode{ModeDocker, ModeNative},
				Versions: []VersionSpec{
					{Version: "18", LTS: true, DockerImage: "node:18-alpine", NativeHint: "Precompiled binary in /opt/opshub/runtimes/node/18", DefaultPort: 3000},
					{Version: "20", LTS: true, DockerImage: "node:20-alpine", NativeHint: "Precompiled binary in /opt/opshub/runtimes/node/20", DefaultPort: 3000},
					{Version: "22", LTS: true, DockerImage: "node:22-alpine", NativeHint: "Precompiled binary in /opt/opshub/runtimes/node/22", DefaultPort: 3000},
				},
			},
			{
				Language:    LangPython,
				DisplayName: "Python",
				Modes:       []Mode{ModeDocker, ModeNative},
				Versions: []VersionSpec{
					{Version: "3.10", DockerImage: "python:3.10-slim", NativeHint: "uv standalone in /opt/opshub/runtimes/python/3.10 + project venv", DefaultPort: 8000},
					{Version: "3.11", DockerImage: "python:3.11-slim", NativeHint: "uv standalone in /opt/opshub/runtimes/python/3.11 + project venv", DefaultPort: 8000},
					{Version: "3.12", LTS: true, DockerImage: "python:3.12-slim", NativeHint: "uv standalone in /opt/opshub/runtimes/python/3.12 + project venv", DefaultPort: 8000},
					{Version: "3.13", DockerImage: "python:3.13-slim", NativeHint: "uv standalone in /opt/opshub/runtimes/python/3.13 + project venv", DefaultPort: 8000},
				},
			},
			{
				Language:    LangJava,
				DisplayName: "Java (Eclipse Temurin)",
				Modes:       []Mode{ModeDocker, ModeNative},
				Versions: []VersionSpec{
					{Version: "8", LTS: true, DockerImage: "eclipse-temurin:8-jre-alpine", NativeHint: "Precompiled Temurin OpenJDK 8 in /opt/opshub/runtimes/java/8", DefaultPort: 8080},
					{Version: "11", LTS: true, DockerImage: "eclipse-temurin:11-jre-alpine", NativeHint: "Precompiled Temurin OpenJDK 11 in /opt/opshub/runtimes/java/11", DefaultPort: 8080},
					{Version: "17", LTS: true, DockerImage: "eclipse-temurin:17-jre-alpine", NativeHint: "Precompiled Temurin OpenJDK 17 in /opt/opshub/runtimes/java/17", DefaultPort: 8080},
					{Version: "21", LTS: true, DockerImage: "eclipse-temurin:21-jre-alpine", NativeHint: "Precompiled Temurin OpenJDK 21 in /opt/opshub/runtimes/java/21", DefaultPort: 8080},
				},
			},
		},
	}
	return &HybridRuntimeProvider{catalog: cat}
}

func (p *HybridRuntimeProvider) Catalog() RuntimeCatalog {
	return p.catalog
}

func (p *HybridRuntimeProvider) lookupVersion(lang Language, version string) (LanguageCatalog, VersionSpec, bool) {
	for _, lc := range p.catalog.Languages {
		if lc.Language != lang {
			continue
		}
		for _, vs := range lc.Versions {
			if vs.Version == version {
				return lc, vs, true
			}
		}
	}
	return LanguageCatalog{}, VersionSpec{}, false
}

func (p *HybridRuntimeProvider) Supported(lang Language, version string, mode Mode) bool {
	if err := ValidateMode(mode); err != nil {
		return false
	}
	_, _, ok := p.lookupVersion(lang, version)
	return ok
}

// InstallPlan produces a compilation-free installation plan for the requested runtime.
func (p *HybridRuntimeProvider) InstallPlan(lang Language, version string, mode Mode) (*InstallPlan, error) {
	if err := ValidateLanguage(lang); err != nil {
		return nil, err
	}
	if err := ValidateVersion(version); err != nil {
		return nil, err
	}
	if err := ValidateMode(mode); err != nil {
		return nil, err
	}
	lc, vs, ok := p.lookupVersion(lang, version)
	if !ok {
		return nil, fmt.Errorf("%w: %s %s (%s)", ErrUnsupported, lang, version, mode)
	}

	plan := &InstallPlan{
		Language:    lang,
		Version:     version,
		Mode:        mode,
		DockerImage: vs.DockerImage,
	}

	if mode == ModeDocker {
		plan.InstallPath = vs.DockerImage
		plan.ArgvSteps = [][]string{
			{"docker", "pull", vs.DockerImage},
		}
		plan.Meta = RuntimeMeta{
			DockerImage: vs.DockerImage,
		}
		if lang == LangPHP {
			defIni := DefaultPHPIniConfig()
			plan.Meta.Extensions = append([]string(nil), lc.DefaultExtensions...)
			plan.Meta.PHPIni = &defIni
			plan.Meta.FPMPort = vs.DefaultPort
		}
		return plan, nil
	}

	// Native compilation-free mode.
	switch lang {
	case LangPHP:
		// Native PHP relies on system packages (apt Sury / dnf Remi), never source compilation.
		unit := fmt.Sprintf("php%s-fpm", version)
		plan.InstallPath = fmt.Sprintf("/etc/php/%s/fpm", version)
		plan.ArgvSteps = [][]string{
			{"systemctl", "status", unit, "--no-pager"},
		}
		defIni := DefaultPHPIniConfig()
		plan.Meta = RuntimeMeta{
			Extensions:  append([]string(nil), lc.DefaultExtensions...),
			PHPIni:      &defIni,
			FPMSocket:   fmt.Sprintf("/run/php/php%s-fpm.sock", version),
			SystemdUnit: unit,
		}
	case LangNode:
		dir := fmt.Sprintf("/opt/opshub/runtimes/node/%s", version)
		plan.InstallPath = dir
		plan.ArgvSteps = [][]string{
			{"mkdir", "-p", dir},
		}
		plan.Meta = RuntimeMeta{
			DetectedFrom: "precompiled-node",
		}
	case LangPython:
		dir := fmt.Sprintf("/opt/opshub/runtimes/python/%s", version)
		plan.InstallPath = dir
		plan.ArgvSteps = [][]string{
			{"mkdir", "-p", dir},
			{"uv", "python", "install", version, "--install-dir", dir},
		}
		plan.Meta = RuntimeMeta{
			DetectedFrom: "uv-standalone",
		}
	case LangJava:
		dir := fmt.Sprintf("/opt/opshub/runtimes/java/%s", version)
		plan.InstallPath = dir
		plan.ArgvSteps = [][]string{
			{"mkdir", "-p", dir},
		}
		plan.Meta = RuntimeMeta{
			DetectedFrom: "eclipse-temurin-precompiled",
		}
	}
	return plan, nil
}

// UpstreamTarget returns the Nginx-consumable upstream URI for inst:
//   - PHP-FPM: fastcgi://127.0.0.1:<port> or fastcgi://unix:/run/php/php<ver>-fpm.sock
//   - Node / Python / Java: http://127.0.0.1:<port>
func (p *HybridRuntimeProvider) UpstreamTarget(inst *AppInstance) (string, error) {
	if err := ValidateAppInstance(inst); err != nil {
		return "", err
	}
	switch inst.Language {
	case LangPHP:
		if inst.Mode == ModeNative && inst.Port == 0 {
			return fmt.Sprintf("fastcgi://unix:/run/php/php%s-fpm.sock", inst.RuntimeVersion), nil
		}
		port := inst.Port
		if port == 0 {
			if _, vs, ok := p.lookupVersion(LangPHP, inst.RuntimeVersion); ok && vs.DefaultPort > 0 {
				port = vs.DefaultPort
			} else {
				port = 9000
			}
		}
		return fmt.Sprintf("fastcgi://127.0.0.1:%d", port), nil
	case LangNode, LangPython, LangJava:
		if inst.Port < 1 || inst.Port > 65535 {
			return "", &ValidationError{Field: "port", Message: "port (1-65535) is required"}
		}
		return fmt.Sprintf("http://127.0.0.1:%d", inst.Port), nil
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupported, inst.Language)
	}
}

func sanitizeIdentifier(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func (p *HybridRuntimeProvider) SystemdUnitName(inst *AppInstance) string {
	return "opshub-app-" + sanitizeIdentifier(inst.Name) + ".service"
}

func (p *HybridRuntimeProvider) DockerContainerName(inst *AppInstance) string {
	return "opshub-app-" + sanitizeIdentifier(inst.Name)
}

// BuildDockerSpec constructs an argv-safe Docker container specification for inst.
// Environment secrets are passed via envFilePath (0600 file), never inline on CLI argv.
func (p *HybridRuntimeProvider) BuildDockerSpec(inst *AppInstance, envFilePath string) (*DockerSpec, error) {
	if err := ValidateAppInstance(inst); err != nil {
		return nil, err
	}
	if inst.Mode != ModeDocker {
		return nil, &ValidationError{Field: "mode", Message: "BuildDockerSpec requires docker mode"}
	}
	_, vs, ok := p.lookupVersion(inst.Language, inst.RuntimeVersion)
	if !ok {
		return nil, fmt.Errorf("%w: %s %s", ErrUnsupported, inst.Language, inst.RuntimeVersion)
	}
	if envFilePath != "" && ContainsForbiddenControlChars(envFilePath) {
		return nil, &ValidationError{Field: "env_file", Message: "envFilePath contains forbidden control characters"}
	}

	cname := p.DockerContainerName(inst)
	spec := &DockerSpec{
		ContainerName: cname,
		Image:         vs.DockerImage,
		WorkDir:       inst.RootDir,
		EnvFilePath:   envFilePath,
	}

	argv := []string{"docker", "run", "-d", "--name", cname}
	if inst.AutoRestart {
		argv = append(argv, "--restart", "unless-stopped")
	}
	if inst.RunAsUser != "" {
		argv = append(argv, "-u", inst.RunAsUser)
	}
	if envFilePath != "" {
		argv = append(argv, "--env-file", envFilePath)
	}

	if inst.Language == LangPHP {
		hostPort := inst.Port
		if hostPort == 0 {
			hostPort = vs.DefaultPort
			if hostPort == 0 {
				hostPort = 9000
			}
		}
		pb := fmt.Sprintf("127.0.0.1:%d:9000", hostPort)
		spec.PortBindings = append(spec.PortBindings, pb)
		argv = append(argv, "-p", pb)

		// Standard PHP-FPM mounts: /www/wwwroot + instance root_dir + php.ini override
		wwwMount := "/www/wwwroot:/www/wwwroot"
		spec.Mounts = append(spec.Mounts, wwwMount)
		argv = append(argv, "-v", wwwMount)
		if inst.RootDir != "/www/wwwroot" && !strings.HasPrefix(inst.RootDir, "/www/wwwroot/") {
			rootMount := inst.RootDir + ":" + inst.RootDir
			spec.Mounts = append(spec.Mounts, rootMount)
			argv = append(argv, "-v", rootMount)
		}
		iniMount := fmt.Sprintf("/opt/opshub/runtimes/php/%s/conf.d/99-opshub.ini:/usr/local/etc/php/conf.d/99-opshub.ini:ro", inst.RuntimeVersion)
		spec.Mounts = append(spec.Mounts, iniMount)
		argv = append(argv, "-v", iniMount)
	} else {
		pb := fmt.Sprintf("127.0.0.1:%d:%d", inst.Port, inst.Port)
		spec.PortBindings = append(spec.PortBindings, pb)
		argv = append(argv, "-p", pb)

		rootMount := inst.RootDir + ":" + inst.RootDir
		spec.Mounts = append(spec.Mounts, rootMount)
		argv = append(argv, "-v", rootMount)
	}

	argv = append(argv, "-w", inst.RootDir, vs.DockerImage)
	if len(inst.StartArgv) > 0 {
		argv = append(argv, inst.StartArgv...)
	}
	spec.RunArgv = argv
	return spec, nil
}

// quoteSystemdArg quotes a single ExecStart token according to systemd.syntax rules.
// Input has already been validated to contain no CR, LF, or NUL bytes.
func quoteSystemdArg(arg string) string {
	if arg == "" {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '\\' || c == '$' || c == '%' || c == ';' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(arg); i++ {
		switch arg[i] {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(arg[i])
		case '$':
			b.WriteString("$$")
		case '%':
			b.WriteString("%%")
		default:
			b.WriteByte(arg[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// resolveNativeExecutable prefixes bare language executables (node/npm/python/java)
// with the precompiled runtime directory under /opt/opshub/runtimes/<lang>/<ver>/bin.
func resolveNativeExecutable(inst *AppInstance) []string {
	argv := append([]string(nil), inst.StartArgv...)
	if len(argv) == 0 {
		return argv
	}
	exe := argv[0]
	if strings.HasPrefix(exe, "/") {
		return argv
	}
	switch inst.Language {
	case LangNode:
		if exe == "node" || exe == "npm" || exe == "npx" {
			argv[0] = fmt.Sprintf("/opt/opshub/runtimes/node/%s/bin/%s", inst.RuntimeVersion, exe)
		}
	case LangPython:
		if exe == "python" || exe == "python3" || exe == "uvicorn" || exe == "gunicorn" {
			argv[0] = path.Join(inst.RootDir, ".venv", "bin", exe)
		}
	case LangJava:
		if exe == "java" {
			argv[0] = fmt.Sprintf("/opt/opshub/runtimes/java/%s/bin/java", inst.RuntimeVersion)
		}
	}
	return argv
}

// BuildSystemdUnit renders a hardened systemd service unit for a native AppInstance.
// Never uses sh -c or shell interpolation; ExecStart is built strictly from start_argv.
func (p *HybridRuntimeProvider) BuildSystemdUnit(inst *AppInstance, envFilePath string) (string, error) {
	if err := ValidateAppInstance(inst); err != nil {
		return "", err
	}
	if inst.Mode != ModeNative {
		return "", &ValidationError{Field: "mode", Message: "BuildSystemdUnit requires native mode"}
	}
	if inst.Language == LangPHP {
		return "", &ValidationError{Field: "language", Message: "native PHP uses system phpX.Y-fpm systemd unit"}
	}
	if envFilePath != "" && ContainsForbiddenControlChars(envFilePath) {
		return "", &ValidationError{Field: "env_file", Message: "envFilePath contains forbidden control characters"}
	}

	resolvedArgv := resolveNativeExecutable(inst)
	quoted := make([]string, len(resolvedArgv))
	for i, tok := range resolvedArgv {
		quoted[i] = quoteSystemdArg(tok)
	}

	var b strings.Builder
	b.WriteString("# Managed by OpsHub — do not edit by hand.\n")
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=OpsHub App Instance %s (%s %s)\n", inst.Name, inst.Language, inst.RuntimeVersion)
	b.WriteString("After=network.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "WorkingDirectory=%s\n", inst.RootDir)
	if inst.RunAsUser != "" {
		fmt.Fprintf(&b, "User=%s\n", inst.RunAsUser)
	}
	switch inst.Language {
	case LangNode:
		fmt.Fprintf(&b, "Environment=PATH=/opt/opshub/runtimes/node/%s/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n", inst.RuntimeVersion)
	case LangPython:
		fmt.Fprintf(&b, "Environment=VIRTUAL_ENV=%s\n", path.Join(inst.RootDir, ".venv"))
		fmt.Fprintf(&b, "Environment=PATH=%s:/opt/opshub/runtimes/python/%s/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n", path.Join(inst.RootDir, ".venv", "bin"), inst.RuntimeVersion)
	case LangJava:
		fmt.Fprintf(&b, "Environment=JAVA_HOME=/opt/opshub/runtimes/java/%s\n", inst.RuntimeVersion)
		fmt.Fprintf(&b, "Environment=PATH=/opt/opshub/runtimes/java/%s/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n", inst.RuntimeVersion)
	}
	fmt.Fprintf(&b, "Environment=PORT=%d\n", inst.Port)
	if envFilePath != "" {
		fmt.Fprintf(&b, "EnvironmentFile=-%s\n", envFilePath)
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoted, " "))
	if inst.AutoRestart {
		b.WriteString("Restart=on-failure\n")
		b.WriteString("RestartSec=3\n")
	} else {
		b.WriteString("Restart=no\n")
	}
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("StandardOutput=journal\n")
	b.WriteString("StandardError=journal\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String(), nil
}

// RenderEnvFile renders validated environment variables as sorted KEY=VALUE lines.
func (p *HybridRuntimeProvider) RenderEnvFile(env map[string]string) (string, error) {
	if err := ValidateEnv(env); err != nil {
		return "", err
	}
	keys := SortedEnvKeys(env)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, env[k])
	}
	return b.String(), nil
}

// RenderPHPIni validates and renders editable php.ini overrides.
func (p *HybridRuntimeProvider) RenderPHPIni(cfg PHPIniConfig) (string, error) {
	if err := ValidatePHPIni(cfg); err != nil {
		return "", err
	}
	return fmt.Sprintf(`; Managed by OpsHub — PHP runtime overrides
memory_limit = %s
upload_max_filesize = %s
post_max_size = %s
max_execution_time = %d
`,
		strings.TrimSpace(cfg.MemoryLimit),
		strings.TrimSpace(cfg.UploadMaxFilesize),
		strings.TrimSpace(cfg.PostMaxSize),
		cfg.MaxExecutionTime,
	), nil
}

// ParsePHPIni extracts editable php.ini parameters, filling defaults for absent keys.
func (p *HybridRuntimeProvider) ParsePHPIni(raw string) PHPIniConfig {
	cfg := DefaultPHPIniConfig()
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "memory_limit":
			if v != "" {
				cfg.MemoryLimit = v
			}
		case "upload_max_filesize":
			if v != "" {
				cfg.UploadMaxFilesize = v
			}
		case "post_max_size":
			if v != "" {
				cfg.PostMaxSize = v
			}
		case "max_execution_time":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.MaxExecutionTime = n
			}
		}
	}
	return cfg
}

// PHPIniHostPath returns the host filesystem path for a PHP runtime's editable php.ini override file.
func (p *HybridRuntimeProvider) PHPIniHostPath(inst *RuntimeInstallation) string {
	if inst == nil {
		return ""
	}
	if inst.Mode == ModeNative {
		if inst.Meta.SystemdUnit == "php-fpm" || inst.InstallPath == "/etc/php-fpm.d" {
			return "/etc/php.d/99-opshub.ini"
		}
		return fmt.Sprintf("/etc/php/%s/fpm/conf.d/99-opshub.ini", inst.Version)
	}
	return fmt.Sprintf("/opt/opshub/runtimes/php/%s/conf.d/99-opshub.ini", inst.Version)
}
