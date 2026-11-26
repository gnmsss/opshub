// Package domain defines the domain contracts, validation rules, and typed
// errors for OpsHub's first-time Setup Mode wizard.
package domain

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	platformconfig "opshub/internal/platform/config"
)

const (
	// MinSetupTokenLength is the minimum accepted length for OPSHUB_SETUP_TOKEN.
	MinSetupTokenLength = 24
	// MinPostgresMajorVersion is the minimum supported PostgreSQL major version.
	MinPostgresMajorVersion = 14
)

var (
	// ErrSetupAlreadyCompleted indicates setup has already finished (HTTP 410).
	ErrSetupAlreadyCompleted = errors.New("setup: already completed")
	// ErrSetupTokenInvalid indicates a missing or wrong X-Setup-Token (HTTP 403).
	ErrSetupTokenInvalid = errors.New("setup: invalid setup token")
	// ErrSetupRateLimited indicates too many failed token attempts from this IP (HTTP 429).
	ErrSetupRateLimited = errors.New("setup: too many failed token attempts")
	// ErrSetupDBNotEmpty indicates the target DB already contains OpsHub users (HTTP 409).
	ErrSetupDBNotEmpty = errors.New("setup: target database already contains existing users")
	// ErrSecretKeyMismatch indicates the active secret.key/OPSHUB_SECRET_KEY cannot
	// decrypt existing encrypted records in the target OpsHub database (HTTP 422).
	ErrSecretKeyMismatch = errors.New("setup: current master key cannot decrypt existing encrypted records")

	validUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)
)

// SupportedDBDrivers returns the strict list of database engines supported in OpsHub v2.1.
// Only "sqlite" and "postgres" are permitted.
func SupportedDBDrivers() []string {
	return []string{"sqlite", "postgres"}
}

// ValidationError represents a 422 field validation error during setup.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Field != "" {
		return e.Field + ": " + e.Message
	}
	return e.Message
}

// DBNotEmptyError wraps ErrSetupDBNotEmpty with the existing user count.
type DBNotEmptyError struct {
	ExistingUsersCount int
}

func (e *DBNotEmptyError) Error() string {
	return fmt.Sprintf("target database already contains %d existing OpsHub user(s)", e.ExistingUsersCount)
}

func (e *DBNotEmptyError) Unwrap() error { return ErrSetupDBNotEmpty }

// DBConfigInput captures database selection parameters for test-db and complete.
type DBConfigInput struct {
	Driver     string `json:"driver"`
	SQLitePath string `json:"sqlite_path,omitempty"`
	DSN        string `json:"dsn,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	User       string `json:"user,omitempty"`
	Password   string `json:"password,omitempty"`
	Database   string `json:"database,omitempty"`
	SSLMode    string `json:"sslmode,omitempty"`
}

// TestDBResult is returned by POST /api/public/setup/test-db.
type TestDBResult struct {
	OK                  bool   `json:"ok"`
	Driver              string `json:"driver"`
	ServerVersion       string `json:"server_version,omitempty"`
	Writable            bool   `json:"writable"`
	HasExistingData     bool   `json:"has_existing_data"`
	ExistingUsersCount  int    `json:"existing_users_count"`
	SecretKeyCompatible bool   `json:"secret_key_compatible"`
	Message             string `json:"message,omitempty"`
}

// CompleteRequest is the payload for POST /api/public/setup/complete.
type CompleteRequest struct {
	Database          DBConfigInput `json:"database"`
	AdminUsername     string        `json:"admin_username"`
	AdminPassword     string        `json:"admin_password"`
	PanelName         string        `json:"panel_name,omitempty"`
	LicenseToken      string        `json:"license_token,omitempty"`
	AllowExistingDB   bool          `json:"allow_existing_db,omitempty"`
	AdoptExistingData bool          `json:"adopt_existing_data,omitempty"`
	Listen            string        `json:"listen,omitempty"`
	Domain            string        `json:"domain,omitempty"`
	TLSCert           string        `json:"tls_cert,omitempty"`
	TLSKey            string        `json:"tls_key,omitempty"`
}

// AdoptsExistingDB reports whether the caller explicitly confirmed adopting an
// existing non-empty OpsHub database (supporting both allow_existing_db and adopt_existing_data).
func (r CompleteRequest) AdoptsExistingDB() bool {
	return r.AllowExistingDB || r.AdoptExistingData
}

// CompleteResult is returned by POST /api/public/setup/complete on success.
type CompleteResult struct {
	Initialized     bool   `json:"initialized"`
	RestartRequired bool   `json:"restart_required"`
	Redirect        string `json:"redirect"`
}

// NormalizeAndValidateDBInput normalizes driver and builds/validates the SQLite
// path or PostgreSQL DSN without touching the filesystem or network.
func NormalizeAndValidateDBInput(dataDir string, in DBConfigInput) (driver, sqlitePath, pgDSN string, err error) {
	rawDriver := strings.TrimSpace(in.Driver)
	if rawDriver == "" {
		rawDriver = "sqlite"
	}
	driver, err = platformconfig.NormalizeDriver(rawDriver)
	if err != nil {
		return "", "", "", &ValidationError{
			Field:   "database.driver",
			Message: "unsupported database driver; only sqlite and postgres are supported",
		}
	}

	if driver == "sqlite" {
		p := strings.TrimSpace(in.SQLitePath)
		if p == "" {
			p = filepath.Join(dataDir, "opshub.db")
		}
		if strings.ContainsRune(p, '\x00') {
			return "", "", "", &ValidationError{Field: "database.sqlite_path", Message: "invalid sqlite path"}
		}
		clean := filepath.Clean(p)
		if clean == "." || clean == "/" || clean == ".." {
			return "", "", "", &ValidationError{Field: "database.sqlite_path", Message: "sqlite_path must point to a database file"}
		}
		if !filepath.IsAbs(clean) {
			clean = filepath.Join(dataDir, clean)
		}
		return driver, clean, "", nil
	}

	// PostgreSQL
	dsn := strings.TrimSpace(in.DSN)
	if dsn != "" {
		if strings.ContainsRune(dsn, '\x00') {
			return "", "", "", &ValidationError{Field: "database.dsn", Message: "invalid postgres DSN"}
		}
		return driver, "", dsn, nil
	}

	host := strings.TrimSpace(in.Host)
	user := strings.TrimSpace(in.User)
	dbName := strings.TrimSpace(in.Database)
	if host == "" {
		return "", "", "", &ValidationError{Field: "database.host", Message: "postgres host or dsn is required"}
	}
	if user == "" {
		return "", "", "", &ValidationError{Field: "database.user", Message: "postgres user is required"}
	}
	if dbName == "" {
		return "", "", "", &ValidationError{Field: "database.database", Message: "postgres database name is required"}
	}
	port := in.Port
	if port == 0 {
		port = 5432
	}
	if port < 1 || port > 65535 {
		return "", "", "", &ValidationError{Field: "database.port", Message: "postgres port must be between 1 and 65535"}
	}
	sslMode := strings.TrimSpace(in.SSLMode)
	if sslMode == "" {
		sslMode = "prefer"
	}
	switch sslMode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return "", "", "", &ValidationError{Field: "database.sslmode", Message: "invalid postgres sslmode"}
	}

	u := &url.URL{
		Scheme: "postgres",
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + dbName,
	}
	if in.Password != "" {
		u.User = url.UserPassword(user, in.Password)
	} else {
		u.User = url.User(user)
	}
	q := url.Values{}
	q.Set("sslmode", sslMode)
	u.RawQuery = q.Encode()
	return driver, "", u.String(), nil
}

// ValidateAdminCredentials validates the initial owner username and password.
// Per PRD v1.1 ([BUG-V21-02]), the initial super-admin password MUST be 10-72
// characters long and include uppercase letters, lowercase letters, and digits.
func ValidateAdminCredentials(username, password string) error {
	u := strings.TrimSpace(username)
	if !validUsernameRe.MatchString(u) {
		return &ValidationError{
			Field:   "admin_username",
			Message: "username must be 2-64 characters starting with an alphanumeric character (letters, digits, ., _, -)",
		}
	}
	if len(password) < 10 || len(password) > 72 {
		return &ValidationError{
			Field:   "admin_password",
			Message: "password must be 10-72 characters and include uppercase letters, lowercase letters, and digits",
		}
	}
	var hasUpper, hasLower, hasDigit bool
	for i := 0; i < len(password); i++ {
		c := password[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return &ValidationError{
			Field:   "admin_password",
			Message: "password must be at least 10 characters and include uppercase letters, lowercase letters, and digits",
		}
	}
	return nil
}

// ValidatePanelName validates an optional panel display name.
func ValidatePanelName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil
	}
	if utf8.RuneCountInString(trimmed) > 64 {
		return &ValidationError{Field: "panel_name", Message: "panel_name must be at most 64 characters"}
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return &ValidationError{Field: "panel_name", Message: "panel_name must contain only printable characters"}
		}
	}
	return nil
}
