package docker

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// RedactedValue replaces sensitive environment variable values in Docker
// inspect responses by default.
const RedactedValue = "***REDACTED***"

var sensitiveEnvTokens = []string{
	"PASSWORD",
	"PASSWD",
	"SECRET",
	"TOKEN",
	"API_KEY",
	"ACCESS_KEY",
	"PRIVATE_KEY",
	"CREDENTIAL",
	"AUTH",
	"DSN",
	"DATABASE_URL",
}

// IsSensitiveEnvKey reports whether an environment variable name matches a
// known sensitive credential pattern (case-insensitive substring/suffix match).
func IsSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	for _, tok := range sensitiveEnvTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

// MaskEnvEntry masks the value part of a "KEY=VALUE" environment string when
// KEY is sensitive, and otherwise applies value-level redaction for embedded
// JSON/KV secrets, Bearer/Basic tokens, and URL credentials.
func MaskEnvEntry(entry string) string {
	idx := strings.IndexByte(entry, '=')
	if idx <= 0 {
		return entry
	}
	key := entry[:idx]
	if IsSensitiveEnvKey(key) {
		return key + "=" + RedactedValue
	}
	val := entry[idx+1:]
	if val == "" {
		return entry
	}
	masked := MaskEnvValue(val)
	if masked == val {
		return entry
	}
	return key + "=" + masked
}

// MaskEnvValue redacts sensitive embedded secrets (JSON fields, single-quoted
// dict fields, KEY=VALUE pairs, Bearer/Basic tokens, URL credentials, PEM keys)
// inside an environment variable value whose outer name is non-sensitive.
func MaskEnvValue(val string) string {
	if val == "" {
		return val
	}
	if strings.Contains(val, "PRIVATE KEY-----") {
		return RedactedValue
	}
	return MaskLogLine(val)
}

// MaskEnvList returns a copy of env with sensitive values replaced by RedactedValue.
func MaskEnvList(env []string) []string {
	if env == nil {
		return nil
	}
	out := make([]string, len(env))
	for i, e := range env {
		out[i] = MaskEnvEntry(e)
	}
	return out
}

func maskEnvAnySlice(obj map[string]any, sectionKey string) {
	sec, ok := obj[sectionKey].(map[string]any)
	if !ok || sec == nil {
		return
	}
	rawEnv, ok := sec["Env"].([]any)
	if !ok {
		return
	}
	for i, item := range rawEnv {
		if s, ok := item.(string); ok {
			rawEnv[i] = MaskEnvEntry(s)
		}
	}
	sec["Env"] = rawEnv
}

// MaskInspectJSON masks sensitive environment variable values inside a Docker
// container inspect JSON payload (Config.Env and ContainerConfig.Env).
// Fails closed if raw is not a valid JSON object.
func MaskInspectJSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty docker inspect payload")
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("docker inspect payload is null")
	}
	maskEnvAnySlice(doc, "Config")
	maskEnvAnySlice(doc, "ContainerConfig")
	masked, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(masked), nil
}

var (
	// Matches embedded URL credentials such as postgres://user:pass@host,
	// mysql://root:pw@host, redis://:secret@host, https://user:token@host.
	logURLCredRe = regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?|ftp)://[^:/@\s]*:)([^@\s]+)(@)`)

	// Matches Authorization headers (Bearer / Basic / Token) and standalone Bearer tokens.
	logAuthHeaderRe = regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)("[^"]+"|'[^']+'|[^\s,;]+)`)
	logBearerRe     = regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)

	// Matches JSON double-quoted key-value pairs for sensitive keys, e.g.
	// {"password":"secret","api_key":"sk-123","auth":"..."}, replacing only the inner value so valid JSON is preserved.
	// Uses explicit boundaries around "auth" so non-secret keys like "author" are preserved.
	logSensitiveJSONKVRe = regexp.MustCompile(`(?i)("(?:[A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTHORIZATION|DATABASE_URL|DSN)[A-Z0-9_.-]*|(?:[A-Z0-9_.-]*[_.-])?AUTH(?:[_.-][A-Z0-9_.-]*)?)"\s*:\s*")((?:\\.|[^"\\])*)(")`)

	// Matches single-quoted key-value pairs for sensitive keys, e.g. {'password': 'secret'}.
	logSensitiveSingleQuotedKVRe = regexp.MustCompile(`(?i)('(?:[A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTHORIZATION|DATABASE_URL|DSN)[A-Z0-9_.-]*|(?:[A-Z0-9_.-]*[_.-])?AUTH(?:[_.-][A-Z0-9_.-]*)?)'\s*:\s*')((?:\\.|[^'\\])*)(')`)

	// Matches KEY=VALUE or KEY: VALUE for sensitive credential names, supporting
	// quoted and unquoted values while preserving non-sensitive log content.
	logSensitiveKVRe = regexp.MustCompile(`(?i)(\b(?:[A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|DATABASE_URL|DSN)[A-Z0-9_.-]*|(?:[A-Z0-9_.-]*[_.-])?AUTH(?:[_.-][A-Z0-9_.-]*)?)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&"']+)`)
)

// MaskLogLine redacts sensitive credential values in a single log line while
// preserving key names and surrounding non-secret diagnostic text.
func MaskLogLine(line string) string {
	if line == "" {
		return line
	}
	out := logURLCredRe.ReplaceAllString(line, "${1}"+RedactedValue+"${3}")
	out = logSensitiveJSONKVRe.ReplaceAllString(out, "${1}"+RedactedValue+"${3}")
	out = logSensitiveSingleQuotedKVRe.ReplaceAllString(out, "${1}"+RedactedValue+"${3}")
	out = logAuthHeaderRe.ReplaceAllString(out, "${1}"+RedactedValue)
	out = logBearerRe.ReplaceAllString(out, "${1}"+RedactedValue)
	out = logSensitiveKVRe.ReplaceAllString(out, "${1}"+RedactedValue)
	return out
}

// MaskLogChunk applies sensitive credential redaction to a streamed container
// log chunk while preserving line endings and non-sensitive bytes.
func MaskLogChunk(chunk []byte) []byte {
	if len(chunk) == 0 {
		return chunk
	}
	s := string(chunk)
	masked := MaskLogLine(s)
	if masked == s {
		return chunk
	}
	return []byte(masked)
}
