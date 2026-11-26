package domain

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var (
	instanceNameRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	unixUserRe       = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	envKeyRe         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	phpSizeRe        = regexp.MustCompile(`^(-1|[1-9][0-9]{0,5}[KMGkmg]?)$`)
	safeVersionRe    = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)
	safeExecutableRe = regexp.MustCompile(`^[a-zA-Z0-9._/@:+-]{1,256}$`)

	disallowedStartExecutables = map[string]bool{
		// Shells
		"sh":         true,
		"bash":       true,
		"dash":       true,
		"ash":        true,
		"zsh":        true,
		"ksh":        true,
		"csh":        true,
		"tcsh":       true,
		"fish":       true,
		"cmd":        true,
		"powershell": true,
		"pwsh":       true,
		"busybox":    true,
		// Command wrappers / privilege escalators / indirect runners
		"env":     true,
		"nohup":   true,
		"nice":    true,
		"timeout": true,
		"stdbuf":  true,
		"setsid":  true,
		"su":      true,
		"sudo":    true,
		"xargs":   true,
		"chrt":    true,
		"ionice":  true,
		"taskset": true,
		"script":  true,
		"expect":  true,
	}
)

// ContainsForbiddenControlChars reports whether s contains CR, LF, or NUL bytes.
func ContainsForbiddenControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// ValidateLanguage checks that lang is one of php, node, python, java.
func ValidateLanguage(lang Language) error {
	switch lang {
	case LangPHP, LangNode, LangPython, LangJava:
		return nil
	default:
		return &ValidationError{
			Field:   "language",
			Message: fmt.Sprintf("unsupported language %q (allowed: php, node, python, java)", lang),
		}
	}
}

// ValidateMode checks that mode is docker or native.
func ValidateMode(mode Mode) error {
	switch mode {
	case ModeDocker, ModeNative:
		return nil
	default:
		return &ValidationError{
			Field:   "mode",
			Message: fmt.Sprintf("unsupported mode %q (allowed: docker, native)", mode),
		}
	}
}

// ValidateVersion checks that version is a safe numeric version string (e.g. "8.3", "22", "3.12").
func ValidateVersion(version string) error {
	if ContainsForbiddenControlChars(version) || !safeVersionRe.MatchString(version) {
		return &ValidationError{
			Field:   "version",
			Message: fmt.Sprintf("invalid runtime version %q", version),
		}
	}
	return nil
}

// ValidateInstanceName validates an app instance name, rejecting control bytes and shell/path chars.
func ValidateInstanceName(name string) error {
	if ContainsForbiddenControlChars(name) {
		return &ValidationError{Field: "name", Message: "name must not contain CR, LF, or NUL bytes"}
	}
	if !instanceNameRe.MatchString(name) {
		return &ValidationError{
			Field:   "name",
			Message: "name must be 1-64 characters matching ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$",
		}
	}
	return nil
}

// ValidateRootDir validates a host application root directory.
func ValidateRootDir(rootDir string) error {
	if ContainsForbiddenControlChars(rootDir) {
		return &ValidationError{Field: "root_dir", Message: "root_dir must not contain CR, LF, or NUL bytes"}
	}
	if rootDir == "" || !strings.HasPrefix(rootDir, "/") {
		return &ValidationError{Field: "root_dir", Message: "root_dir must be an absolute path"}
	}
	for _, seg := range strings.Split(rootDir, "/") {
		if seg == ".." {
			return &ValidationError{Field: "root_dir", Message: "root_dir must not contain path traversal (..)"}
		}
	}
	clean := path.Clean(rootDir)
	if clean == "/" {
		return &ValidationError{Field: "root_dir", Message: "root_dir cannot be /"}
	}
	return nil
}

// ValidateRunAsUser validates an optional Linux user name.
func ValidateRunAsUser(user string) error {
	if user == "" {
		return nil
	}
	if ContainsForbiddenControlChars(user) {
		return &ValidationError{Field: "run_as_user", Message: "run_as_user must not contain CR, LF, or NUL bytes"}
	}
	if !unixUserRe.MatchString(user) {
		return &ValidationError{
			Field:   "run_as_user",
			Message: fmt.Sprintf("invalid run_as_user %q", user),
		}
	}
	return nil
}

// ValidateStartArgv validates that start_argv is a clean argv slice with no control characters,
// disallowed shell wrappers, or shell/systemd command substitution patterns.
// Shell string concatenation is strictly forbidden.
func ValidateStartArgv(lang Language, argv []string) error {
	if len(argv) == 0 {
		if lang == LangPHP {
			// PHP-FPM instances use the standard FPM entrypoint when start_argv is omitted.
			return nil
		}
		return &ValidationError{
			Field:   "start_argv",
			Message: "start_argv must contain at least one element for non-PHP runtimes",
		}
	}
	if len(argv) > 64 {
		return &ValidationError{
			Field:   "start_argv",
			Message: "start_argv exceeds maximum of 64 arguments",
		}
	}
	for i, arg := range argv {
		if len(arg) > 4096 {
			return &ValidationError{
				Field:   "start_argv",
				Message: fmt.Sprintf("start_argv[%d] exceeds maximum length of 4096 bytes", i),
			}
		}
		if ContainsForbiddenControlChars(arg) || strings.IndexFunc(arg, unicode.IsControl) != -1 {
			return &ValidationError{
				Field:   "start_argv",
				Message: fmt.Sprintf("start_argv[%d] must not contain control characters", i),
			}
		}
		if i == 0 {
			if strings.TrimSpace(arg) == "" ||
				!safeExecutableRe.MatchString(arg) ||
				strings.HasPrefix(arg, "-") ||
				strings.HasSuffix(arg, "/") ||
				strings.Contains(arg, "..") {
				return &ValidationError{
					Field:   "start_argv",
					Message: "start_argv[0] must be a safe executable name or path without leading '-', spaces, or shell metacharacters",
				}
			}
			segs := strings.Split(arg, "/")
			lastSeg := segs[len(segs)-1]
			clean := path.Clean(arg)
			if arg == "." || arg == ".." ||
				clean == "." || clean == ".." || clean == "/" ||
				strings.HasPrefix(clean, "-") ||
				lastSeg == "." || lastSeg == ".." || strings.HasSuffix(lastSeg, ".") {
				return &ValidationError{
					Field:   "start_argv",
					Message: "start_argv[0] must not be a dot path or end with a dot segment",
				}
			}
			for _, candidate := range []string{
				strings.ToLower(path.Base(arg)),
				strings.ToLower(path.Base(clean)),
				strings.ToLower(clean),
			} {
				norm := strings.TrimSuffix(candidate, ".exe")
				if disallowedStartExecutables[candidate] || disallowedStartExecutables[norm] {
					return &ValidationError{
						Field:   "start_argv",
						Message: fmt.Sprintf("start_argv[0] cannot invoke shell or command wrapper %q directly", path.Base(clean)),
					}
				}
			}
			continue
		}
		if strings.ContainsAny(arg, "`") || strings.Contains(arg, "$(") || strings.Contains(arg, "${") {
			return &ValidationError{
				Field:   "start_argv",
				Message: fmt.Sprintf("start_argv[%d] must not contain shell substitution syntax", i),
			}
		}
	}
	return nil
}

// ValidateEnv validates environment variable keys and values, rejecting CR, LF, and NUL bytes.
func ValidateEnv(env map[string]string) error {
	if len(env) > 256 {
		return &ValidationError{Field: "env", Message: "env exceeds maximum of 256 variables"}
	}
	for k, v := range env {
		if ContainsForbiddenControlChars(k) || !envKeyRe.MatchString(k) {
			return &ValidationError{
				Field:   "env",
				Message: fmt.Sprintf("invalid environment variable key %q", k),
			}
		}
		if ContainsForbiddenControlChars(v) {
			return &ValidationError{
				Field:   "env",
				Message: fmt.Sprintf("environment variable %q value must not contain CR, LF, or NUL bytes", k),
			}
		}
	}
	return nil
}

// ValidatePort validates the listening port for an AppInstance.
func ValidatePort(lang Language, mode Mode, port int) error {
	if port < 0 || port > 65535 {
		return &ValidationError{Field: "port", Message: "port must be between 0 and 65535"}
	}
	if lang != LangPHP && port == 0 {
		return &ValidationError{Field: "port", Message: "port (1-65535) is required for node, python, and java instances"}
	}
	if lang == LangPHP && mode == ModeDocker && port == 0 {
		// Default 9000 will be applied during normalization.
		return nil
	}
	return nil
}

// ValidateAppInstance validates every field of an AppInstance according to OpsHub 1.0 security hard rules.
func ValidateAppInstance(inst *AppInstance) error {
	if inst == nil {
		return &ValidationError{Field: "instance", Message: "app instance is required"}
	}
	if err := ValidateInstanceName(inst.Name); err != nil {
		return err
	}
	if err := ValidateLanguage(inst.Language); err != nil {
		return err
	}
	if err := ValidateVersion(inst.RuntimeVersion); err != nil {
		return err
	}
	if err := ValidateMode(inst.Mode); err != nil {
		return err
	}
	if err := ValidateRootDir(inst.RootDir); err != nil {
		return err
	}
	if err := ValidateRunAsUser(inst.RunAsUser); err != nil {
		return err
	}
	if err := ValidateStartArgv(inst.Language, inst.StartArgv); err != nil {
		return err
	}
	if err := ValidatePort(inst.Language, inst.Mode, inst.Port); err != nil {
		return err
	}
	if err := ValidateEnv(inst.Env); err != nil {
		return err
	}
	return nil
}

// SortedEnvKeys returns a deterministic sorted slice of keys from env.
func SortedEnvKeys(env map[string]string) []string {
	if len(env) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ValidatePHPIni validates editable php.ini parameters.
func ValidatePHPIni(cfg PHPIniConfig) error {
	if ContainsForbiddenControlChars(cfg.MemoryLimit) || !phpSizeRe.MatchString(strings.TrimSpace(cfg.MemoryLimit)) {
		return &ValidationError{Field: "memory_limit", Message: "invalid memory_limit (e.g. 128M, 256M, 1G, or -1)"}
	}
	if ContainsForbiddenControlChars(cfg.UploadMaxFilesize) || !phpSizeRe.MatchString(strings.TrimSpace(cfg.UploadMaxFilesize)) || strings.TrimSpace(cfg.UploadMaxFilesize) == "-1" {
		return &ValidationError{Field: "upload_max_filesize", Message: "invalid upload_max_filesize (e.g. 64M, 256M)"}
	}
	if ContainsForbiddenControlChars(cfg.PostMaxSize) || !phpSizeRe.MatchString(strings.TrimSpace(cfg.PostMaxSize)) || strings.TrimSpace(cfg.PostMaxSize) == "-1" {
		return &ValidationError{Field: "post_max_size", Message: "invalid post_max_size (e.g. 64M, 256M)"}
	}
	if cfg.MaxExecutionTime < 1 || cfg.MaxExecutionTime > 86400 {
		return &ValidationError{Field: "max_execution_time", Message: "max_execution_time must be between 1 and 86400 seconds"}
	}
	return nil
}
