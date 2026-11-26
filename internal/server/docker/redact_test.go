package docker

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMaskInspectJSONRedactsSensitiveEnvVars(t *testing.T) {
	raw := json.RawMessage(`{
		"Id": "abc123",
		"Name": "/mysql-prod",
		"Config": {
			"Image": "mysql:8",
			"Env": [
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/bin",
				"TZ=Asia/Shanghai",
				"MYSQL_DATABASE=appdb",
				"MYSQL_USER=appuser",
				"MYSQL_ROOT_PASSWORD=super-secret-root-pw",
				"MYSQL_PASSWORD=app-pw-123",
				"POSTGRES_PASSWORD=pg-secret",
				"db_passwd=lower-passwd-val",
				"JWT_SECRET=my-jwt-signing-secret",
				"GITHUB_TOKEN=ghp_1234567890abcdef",
				"OPENAI_API_KEY=sk-live-secret",
				"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
				"SSH_PRIVATE_KEY=-----BEGIN OPENSSH PRIVATE KEY-----",
				"GOOGLE_APPLICATION_CREDENTIALS=/secrets/gcp.json",
				"BASIC_AUTH=admin:hunter2",
				"SENTRY_DSN=https://secret@sentry.io/1",
				"DATABASE_URL=postgres://user:pass@127.0.0.1:5432/db",
				"NODE_ENV=production"
			]
		},
		"ContainerConfig": {
			"Env": [
				"REDIS_PASSWORD=redis-pw-secret",
				"PORT=6379"
			]
		}
	}`)

	masked, err := MaskInspectJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	text := string(masked)
	for _, leaked := range []string{
		"super-secret-root-pw",
		"app-pw-123",
		"pg-secret",
		"lower-passwd-val",
		"my-jwt-signing-secret",
		"ghp_1234567890abcdef",
		"sk-live-secret",
		"AKIAIOSFODNN7EXAMPLE",
		"BEGIN OPENSSH PRIVATE KEY",
		"/secrets/gcp.json",
		"admin:hunter2",
		"https://secret@sentry.io/1",
		"postgres://user:pass@127.0.0.1:5432/db",
		"redis-pw-secret",
	} {
		if strings.Contains(text, leaked) {
			t.Errorf("masked inspect output leaked secret %q", leaked)
		}
	}

	var parsed struct {
		Config          struct{ Env []string }
		ContainerConfig struct{ Env []string }
	}
	if err := json.Unmarshal(masked, &parsed); err != nil {
		t.Fatal(err)
	}
	wantPresent := map[string]bool{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/bin": true,
		"TZ=Asia/Shanghai":                 true,
		"MYSQL_DATABASE=appdb":             true,
		"MYSQL_USER=appuser":               true,
		"NODE_ENV=production":              true,
		"MYSQL_ROOT_PASSWORD=***REDACTED***": true,
		"JWT_SECRET=***REDACTED***":        true,
		"DATABASE_URL=***REDACTED***":      true,
		"SENTRY_DSN=***REDACTED***":        true,
	}
	for _, entry := range parsed.Config.Env {
		delete(wantPresent, entry)
	}
	if len(wantPresent) != 0 {
		t.Fatalf("missing expected env entries: %v (got %v)", wantPresent, parsed.Config.Env)
	}
	if len(parsed.ContainerConfig.Env) != 2 || parsed.ContainerConfig.Env[0] != "REDIS_PASSWORD=***REDACTED***" || parsed.ContainerConfig.Env[1] != "PORT=6379" {
		t.Fatalf("unexpected ContainerConfig.Env: %v", parsed.ContainerConfig.Env)
	}

	// Invalid JSON must fail closed.
	if _, err := MaskInspectJSON(json.RawMessage(`not-json`)); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestMaskLogChunkRedactsCredentialsAndPreservesNormalLogs(t *testing.T) {
	input := strings.Join([]string{
		`2026-11-25T10:00:00Z INFO server listening on :8080 env=production`,
		`DB_PASSWORD=my-super-secret-pw MYSQL_ROOT_PASSWORD="quoted-root-pw"`,
		`APP_SECRET=jwt-signing-secret-999 GITHUB_TOKEN=ghp_1234567890abcdef`,
		`OPENAI_API_KEY: sk-live-secret-key-42`,
		`Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig`,
		`connecting to postgres://appuser:pg-pass-123@10.0.0.5:5432/opshub?sslmode=disable`,
		`connecting to mysql://root:mysql-pw-456@127.0.0.1:3306/prod`,
		`connecting to redis://:redis-secret-789@127.0.0.1:6379/0`,
		`GET /api/health 200 OK latency=4.2ms`,
	}, "\n")

	masked := string(MaskLogChunk([]byte(input)))

	for _, leaked := range []string{
		"my-super-secret-pw",
		"quoted-root-pw",
		"jwt-signing-secret-999",
		"ghp_1234567890abcdef",
		"sk-live-secret-key-42",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
		"pg-pass-123",
		"mysql-pw-456",
		"redis-secret-789",
	} {
		if strings.Contains(masked, leaked) {
			t.Errorf("masked log leaked secret %q:\n%s", leaked, masked)
		}
	}

	for _, preserved := range []string{
		"2026-11-25T10:00:00Z INFO server listening on :8080 env=production",
		"DB_PASSWORD=***REDACTED***",
		"MYSQL_ROOT_PASSWORD=***REDACTED***",
		"APP_SECRET=***REDACTED***",
		"GITHUB_TOKEN=***REDACTED***",
		"OPENAI_API_KEY: ***REDACTED***",
		"Authorization: Bearer ***REDACTED***",
		"postgres://appuser:***REDACTED***@10.0.0.5:5432/opshub?sslmode=disable",
		"mysql://root:***REDACTED***@127.0.0.1:3306/prod",
		"redis://:***REDACTED***@127.0.0.1:6379/0",
		"GET /api/health 200 OK latency=4.2ms",
	} {
		if !strings.Contains(masked, preserved) {
			t.Errorf("masked log missing expected content %q:\n%s", preserved, masked)
		}
	}
}

func TestMaskLogLineRedactsJSONSecretsAndPreservesValidJSON(t *testing.T) {
	line := `{"level":"info","author":"alice","password":"super-json-password","api_key":"sk-json-999","db_token":"tok_abc123","authorization":"Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.payload.sig","dsn":"postgres://u:pw@10.0.0.1:5432/db","msg":"ready"}`
	masked := MaskLogLine(line)

	for _, leaked := range []string{"super-json-password", "sk-json-999", "tok_abc123", "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9", "postgres://u:pw@10.0.0.1:5432/db"} {
		if strings.Contains(masked, leaked) {
			t.Fatalf("JSON log line leaked %q: %s", leaked, masked)
		}
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(masked), &parsed); err != nil {
		t.Fatalf("masked JSON log line is not valid JSON: %v\nline=%s", err, masked)
	}
	if parsed["author"] != "alice" || parsed["level"] != "info" || parsed["msg"] != "ready" {
		t.Fatalf("non-secret JSON fields altered: %+v", parsed)
	}
	for _, k := range []string{"password", "api_key", "db_token", "authorization", "dsn"} {
		if parsed[k] != RedactedValue {
			t.Errorf("expected %s=%s, got %q", k, RedactedValue, parsed[k])
		}
	}

	singleQuoted := `{'level':'warn', 'client_secret': 'sq-secret-42', 'user': 'bob'}`
	maskedSQ := MaskLogLine(singleQuoted)
	if strings.Contains(maskedSQ, "sq-secret-42") || !strings.Contains(maskedSQ, "'client_secret': '***REDACTED***'") || !strings.Contains(maskedSQ, "'user': 'bob'") {
		t.Fatalf("unexpected single-quoted log masking: %s", maskedSQ)
	}
}

func TestMaskInspectJSONRedactsNestedJSONAndValueSecrets(t *testing.T) {
	raw := json.RawMessage(`{
		"Id": "ce-bug-17",
		"Name": "/qa-env-box",
		"Config": {
			"Env": [
				"API_SECRET=SuperSecretVal_999",
				"JSON_CFG={\"token\":\"JsonSecret_888\",\"nested\":{\"password\":\"NestedPw_123\",\"client_secret\":\"CS_456\",\"auth\":\"AuthVal_789\"},\"author\":\"alice\",\"host\":\"127.0.0.1\"}",
				"APP_DSN_CFG=postgres://ops:DbPass999@10.0.0.9:5432/prod",
				"HEADER_CFG=Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
				"PORT=6379",
				"NODE_ENV=production"
			]
		}
	}`)

	masked, err := MaskInspectJSON(raw)
	if err != nil {
		t.Fatalf("MaskInspectJSON: %v", err)
	}
	text := string(masked)
	for _, leaked := range []string{
		"SuperSecretVal_999",
		"JsonSecret_888",
		"NestedPw_123",
		"CS_456",
		"AuthVal_789",
		"DbPass999",
		"eyJhbGciOiJIUzI1NiJ9.payload.sig",
	} {
		if strings.Contains(text, leaked) {
			t.Errorf("CE-BUG-17 regression: masked inspect leaked %q in %s", leaked, text)
		}
	}

	var parsed struct {
		Config struct{ Env []string }
	}
	if err := json.Unmarshal(masked, &parsed); err != nil {
		t.Fatalf("unmarshal masked inspect: %v", err)
	}
	envMap := map[string]string{}
	for _, e := range parsed.Config.Env {
		k, v, _ := strings.Cut(e, "=")
		envMap[k] = v
	}
	if envMap["API_SECRET"] != RedactedValue {
		t.Errorf("API_SECRET = %q, want %q", envMap["API_SECRET"], RedactedValue)
	}
	if envMap["PORT"] != "6379" || envMap["NODE_ENV"] != "production" {
		t.Errorf("non-secret env vars altered: PORT=%q NODE_ENV=%q", envMap["PORT"], envMap["NODE_ENV"])
	}
	var cfgObj struct {
		Token  string `json:"token"`
		Author string `json:"author"`
		Host   string `json:"host"`
		Nested struct {
			Password     string `json:"password"`
			ClientSecret string `json:"client_secret"`
			Auth         string `json:"auth"`
		} `json:"nested"`
	}
	if err := json.Unmarshal([]byte(envMap["JSON_CFG"]), &cfgObj); err != nil {
		t.Fatalf("JSON_CFG is no longer valid JSON after masking: %v (val=%q)", err, envMap["JSON_CFG"])
	}
	if cfgObj.Token != RedactedValue || cfgObj.Nested.Password != RedactedValue ||
		cfgObj.Nested.ClientSecret != RedactedValue || cfgObj.Nested.Auth != RedactedValue {
		t.Fatalf("nested JSON secrets not redacted: %+v", cfgObj)
	}
	if cfgObj.Author != "alice" || cfgObj.Host != "127.0.0.1" {
		t.Fatalf("non-secret JSON fields corrupted: %+v", cfgObj)
	}
}
