// Package database manages MySQL, PostgreSQL and Redis instances on managed
// servers by running their command-line clients through the agent.
//
// Secrets never appear in argv: passwords are passed as environment
// variables (docker exec -e NAME forwards them without a value on the
// command line) and SQL is sent on stdin.
package database

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

var (
	nameRe     = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9._%:-]{1,255}$`)
	passwordRe = regexp.MustCompile(`^[A-Za-z0-9!@#%^&*()_+=.,:;?~-]{8,128}$`)
	addrRe     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	// ContainerRe matches docker container names/IDs.
	ContainerRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

func ValidName(s string) error {
	if !nameRe.MatchString(s) {
		return fmt.Errorf("名称 %q 无效：只能包含字母、数字和下划线，最长 64 位", s)
	}
	return nil
}

func ValidPassword(s string) error {
	if !passwordRe.MatchString(s) {
		return errors.New("密码需 8-128 位，只能包含字母、数字和 !@#%^&*()_+=.,:;?~- （不支持引号、反斜杠、$ 和空格）")
	}
	return nil
}

// ValidateInstance checks connection fields before they are used in commands.
func ValidateInstance(d *store.DBInstance) error {
	switch d.Type {
	case "mysql", "postgres", "redis", "mongodb":
	default:
		return fmt.Errorf("未知数据库类型 %q", d.Type)
	}
	switch d.Mode {
	case "container":
		if !ContainerRe.MatchString(d.Container) {
			return errors.New("容器名无效")
		}
	case "host":
		if !addrRe.MatchString(d.Host) || d.Port < 1 || d.Port > 65535 {
			return errors.New("地址或端口无效")
		}
	default:
		return fmt.Errorf("未知连接方式 %q", d.Mode)
	}
	if d.Type == "mongodb" {
		if d.Username != "" && !nameRe.MatchString(d.Username) {
			return errors.New("管理员用户名无效")
		}
		if d.AuthSource != "" && !nameRe.MatchString(d.AuthSource) {
			return errors.New("认证库 auth_source 无效")
		}
	} else if d.Type != "redis" && !nameRe.MatchString(d.Username) {
		return errors.New("管理员用户名无效")
	}
	return nil
}

// Client runs commands against one instance.
type Client struct {
	Inst     *store.DBInstance
	Password string
	Ctrl     agentv1.AgentControlServiceClient
}

// pwEnv is the environment variable each client reads the password from.
func (c Client) pwEnv() string {
	switch c.Inst.Type {
	case "mysql":
		return "MYSQL_PWD"
	case "postgres":
		return "PGPASSWORD"
	case "mongodb":
		return "OPSHUB_MONGO_PASS"
	default:
		return "REDISCLI_AUTH"
	}
}

func (c Client) passPasswordEnv() bool {
	return (c.Inst.Type != "redis" && c.Inst.Type != "mongodb") || c.Password != ""
}

// Argv returns argv to run tool against the instance, plus the env carrying
// the password.
func (c Client) Argv(tool string, args ...string) ([]string, []string) {
	var env []string
	if c.passPasswordEnv() {
		env = []string{c.pwEnv() + "=" + c.Password}
	}
	var argv []string
	if c.Inst.Mode == "container" {
		if c.passPasswordEnv() {
			argv = []string{"docker", "exec", "-i", "-e", c.pwEnv(), c.Inst.Container, tool}
		} else {
			argv = []string{"docker", "exec", "-i", c.Inst.Container, tool}
		}
	} else {
		argv = []string{tool}
	}
	switch c.Inst.Type {
	case "mysql":
		argv = append(argv, "-u"+c.Inst.Username)
		if c.Inst.Mode == "host" {
			argv = append(argv, "-h", c.Inst.Host, "-P", strconv.Itoa(c.Inst.Port), "--protocol=TCP")
		}
	case "postgres":
		argv = append(argv, "-U", c.Inst.Username)
		if c.Inst.Mode == "host" {
			argv = append(argv, "-h", c.Inst.Host, "-p", strconv.Itoa(c.Inst.Port))
		}
	case "redis":
		if c.Inst.Mode == "host" {
			argv = append(argv, "-h", c.Inst.Host, "-p", strconv.Itoa(c.Inst.Port))
		}
	case "mongodb":
		if c.Inst.Mode == "host" {
			argv = append(argv, "--host", c.Inst.Host, "--port", strconv.Itoa(c.Inst.Port))
		}
	}
	return append(argv, args...), env
}

// mysqlFallbackTool returns the MariaDB 11+ CLI binary name corresponding to a
// legacy MySQL client binary name, or "" when no fallback applies.
func mysqlFallbackTool(tool string) string {
	switch tool {
	case "mysql":
		return "mariadb"
	case "mysqldump":
		return "mariadb-dump"
	default:
		return ""
	}
}

// isMissingBinaryFailure reports whether a remote exec error indicates the
// requested CLI binary does not exist in PATH (e.g. `mysql` removed in MariaDB 11).
func isMissingBinaryFailure(exitCode int, stderr string) bool {
	if exitCode == 126 || exitCode == 127 {
		return true
	}
	low := strings.ToLower(stderr)
	return strings.Contains(low, "executable file not found") ||
		strings.Contains(low, "not found") ||
		strings.Contains(low, "no such file or directory")
}

// ShellPrefix returns a shell fragment invoking tool, referencing only
// environment variables (set by ShellEnv), for use in backup scripts.
func (c Client) ShellPrefix(tool string) string {
	var b strings.Builder
	alt := ""
	if c.Inst.Type == "mysql" {
		alt = mysqlFallbackTool(tool)
	}
	if c.Inst.Mode == "container" {
		if c.passPasswordEnv() {
			b.WriteString(`docker exec -i -e ` + c.pwEnv() + ` "$OPSHUB_CONTAINER" `)
		} else {
			b.WriteString(`docker exec -i "$OPSHUB_CONTAINER" `)
		}
		if alt != "" {
			b.WriteString(`sh -c 'exec "$(command -v ` + alt + ` || command -v ` + tool + ` || echo ` + tool + `)" "$@"' _`)
		} else {
			b.WriteString(tool)
		}
	} else {
		if alt != "" {
			b.WriteString(`"$(command -v ` + alt + ` || command -v ` + tool + ` || echo ` + tool + `)"`)
		} else {
			b.WriteString(tool)
		}
	}
	switch c.Inst.Type {
	case "mysql":
		b.WriteString(` -u"$OPSHUB_DBUSER"`)
		if c.Inst.Mode == "host" {
			b.WriteString(` -h "$OPSHUB_DBHOST" -P "$OPSHUB_DBPORT" --protocol=TCP`)
		}
	case "postgres":
		b.WriteString(` -U "$OPSHUB_DBUSER"`)
		if c.Inst.Mode == "host" {
			b.WriteString(` -h "$OPSHUB_DBHOST" -p "$OPSHUB_DBPORT"`)
		}
	case "redis":
		if c.Inst.Mode == "host" {
			b.WriteString(` -h "$OPSHUB_DBHOST" -p "$OPSHUB_DBPORT"`)
		}
	case "mongodb":
		if c.Inst.Mode == "host" {
			b.WriteString(` --host "$OPSHUB_DBHOST" --port "$OPSHUB_DBPORT"`)
		}
	}
	return b.String()
}

// ShellEnv returns the variables ShellPrefix refers to.
func (c Client) ShellEnv() []string {
	env := make([]string, 0, 6)
	if c.passPasswordEnv() {
		env = append(env, c.pwEnv()+"="+c.Password)
	}
	return append(env,
		"OPSHUB_CONTAINER="+c.Inst.Container,
		"OPSHUB_DBUSER="+c.Inst.Username,
		"OPSHUB_DBHOST="+c.Inst.Host,
		"OPSHUB_DBPORT="+strconv.Itoa(c.Inst.Port),
		"OPSHUB_MONGO_AUTHDB="+c.mongoAuthSource(),
	)
}

func (c Client) exec(ctx context.Context, tool string, args []string, stdin string) (string, error) {
	return c.execWithTimeout(ctx, tool, args, stdin, 2*time.Minute)
}

// cleanStderr drops client noise (password warnings) from error output.
func cleanStderr(b []byte) string {
	var keep []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.Contains(l, "Using a password") || strings.Contains(l, "MYSQL_PWD") || strings.HasPrefix(l, "Warning: AUTH") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "\n")
}

// Query runs SQL (mysql/postgres) and returns tab-separated rows.
func (c Client) Query(ctx context.Context, sql string) ([][]string, error) {
	var out string
	var err error
	switch c.Inst.Type {
	case "mysql":
		out, err = c.exec(ctx, "mysql", []string{"-N", "-B"}, sql)
	case "postgres":
		out, err = c.exec(ctx, "psql", []string{"-d", "postgres", "-At", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-q"}, sql)
	default:
		return nil, errors.New("not a SQL database")
	}
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line != "" {
			rows = append(rows, strings.Split(line, "\t"))
		}
	}
	return rows, nil
}

// Redis runs a redis-cli command.
func (c Client) Redis(ctx context.Context, args ...string) (string, error) {
	return c.exec(ctx, "redis-cli", args, "")
}

// Ping verifies credentials and returns the server version.
func (c Client) Ping(ctx context.Context) (string, error) {
	switch c.Inst.Type {
	case "mysql":
		rows, err := c.Query(ctx, "SELECT VERSION();")
		if err != nil || len(rows) == 0 {
			return "", orErr(err, "无法获取版本")
		}
		return rows[0][0], nil
	case "postgres":
		rows, err := c.Query(ctx, "SHOW server_version;")
		if err != nil || len(rows) == 0 {
			return "", orErr(err, "无法获取版本")
		}
		return strings.Fields(rows[0][0])[0], nil
	case "mongodb":
		return c.mongoPing(ctx)
	default:
		info, err := c.RedisInfo(ctx)
		if err != nil {
			return "", err
		}
		if info["redis_version"] == "" {
			return "", errors.New("认证失败或不是 Redis")
		}
		return info["redis_version"], nil
	}
}

func orErr(err error, msg string) error {
	if err != nil {
		return err
	}
	return errors.New(msg)
}

// RedisInfo parses INFO output into key/value pairs.
func (c Client) RedisInfo(ctx context.Context) (map[string]string, error) {
	out, err := c.Redis(ctx, "INFO")
	if err != nil {
		return nil, err
	}
	if strings.Contains(out, "NOAUTH") || strings.Contains(out, "WRONGPASS") {
		return nil, errors.New("Redis 密码错误")
	}
	info := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if k, v, ok := strings.Cut(l, ":"); ok && !strings.HasPrefix(l, "#") {
			info[k] = v
		}
	}
	return info, nil
}

// ---- databases & users ----

type Database struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Keys   int64  `json:"keys,omitempty"` // redis
	System bool   `json:"system"`
}

var mysqlSystem = map[string]bool{"mysql": true, "information_schema": true, "performance_schema": true, "sys": true}

func (c Client) Databases(ctx context.Context) ([]Database, error) {
	out := []Database{}
	switch c.Inst.Type {
	case "mysql":
		rows, err := c.Query(ctx, `SELECT s.schema_name, COALESCE(SUM(t.data_length + t.index_length), 0)
			FROM information_schema.schemata s LEFT JOIN information_schema.tables t ON t.table_schema = s.schema_name
			GROUP BY s.schema_name ORDER BY s.schema_name;`)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			size, _ := strconv.ParseInt(r[1], 10, 64)
			out = append(out, Database{Name: r[0], Size: size, System: mysqlSystem[r[0]]})
		}
	case "postgres":
		rows, err := c.Query(ctx, `SELECT datname, pg_database_size(datname) FROM pg_database WHERE NOT datistemplate ORDER BY datname;`)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			size, _ := strconv.ParseInt(r[1], 10, 64)
			out = append(out, Database{Name: r[0], Size: size, System: r[0] == "postgres"})
		}
	case "mongodb":
		return c.mongoDatabases(ctx)
	case "redis":
		info, err := c.RedisInfo(ctx)
		if err != nil {
			return nil, err
		}
		for k, v := range info {
			if !strings.HasPrefix(k, "db") {
				continue
			}
			var keys int64
			for _, kv := range strings.Split(v, ",") {
				if n, ok := strings.CutPrefix(kv, "keys="); ok {
					keys, _ = strconv.ParseInt(n, 10, 64)
				}
			}
			out = append(out, Database{Name: k, Keys: keys})
		}
	}
	return out, nil
}

type User struct {
	Name   string `json:"name"`
	Host   string `json:"host,omitempty"`
	System bool   `json:"system"`
}

func (c Client) Users(ctx context.Context) ([]User, error) {
	out := []User{}
	switch c.Inst.Type {
	case "mysql":
		rows, err := c.Query(ctx, `SELECT user, host FROM mysql.user ORDER BY user, host;`)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, User{Name: r[0], Host: r[1], System: strings.HasPrefix(r[0], "mysql.") || r[0] == "root"})
		}
	case "postgres":
		rows, err := c.Query(ctx, `SELECT rolname, rolsuper FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY rolname;`)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, User{Name: r[0], System: r[1] == "t"})
		}
	case "mongodb":
		return c.mongoUsers(ctx)
	default:
		return nil, errors.New("Redis 没有用户管理")
	}
	return out, nil
}

// CreateDatabase creates a database and, if user is set, a user that owns
// it (postgres) / has all privileges on it (mysql).
func (c Client) CreateDatabase(ctx context.Context, name, user, password string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if user != "" {
		if err := ValidName(user); err != nil {
			return err
		}
		if err := ValidPassword(password); err != nil {
			return err
		}
	}
	var sql string
	switch c.Inst.Type {
	case "mysql":
		sql = fmt.Sprintf("CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n", name)
		if user != "" {
			sql += fmt.Sprintf("CREATE USER '%s'@'%%' IDENTIFIED BY '%s';\nGRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%';\nFLUSH PRIVILEGES;\n",
				user, password, name, user)
		}
	case "postgres":
		owner := ""
		if user != "" {
			sql = fmt.Sprintf("CREATE ROLE \"%s\" LOGIN PASSWORD '%s';\n", user, password)
			owner = fmt.Sprintf(" OWNER \"%s\"", user)
		}
		sql += fmt.Sprintf("CREATE DATABASE \"%s\"%s ENCODING 'UTF8';\n", name, owner)
	case "mongodb":
		return c.mongoCreateDatabase(ctx, name, user, password)
	default:
		return errors.New("Redis 不支持创建数据库")
	}
	_, err := c.Query(ctx, sql)
	return err
}

func (c Client) DropDatabase(ctx context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	switch c.Inst.Type {
	case "mysql":
		if mysqlSystem[name] {
			return errors.New("不能删除系统数据库")
		}
		_, err := c.Query(ctx, fmt.Sprintf("DROP DATABASE `%s`;", name))
		return err
	case "postgres":
		if name == "postgres" {
			return errors.New("不能删除系统数据库")
		}
		_, err := c.Query(ctx, fmt.Sprintf(`DROP DATABASE "%s" WITH (FORCE);`, name))
		return err
	case "mongodb":
		return c.mongoDropDatabase(ctx, name)
	}
	return errors.New("不支持")
}

func (c Client) SetPassword(ctx context.Context, user, host, password string) error {
	if err := ValidName(user); err != nil {
		return err
	}
	if err := ValidPassword(password); err != nil {
		return err
	}
	switch c.Inst.Type {
	case "mysql":
		if !hostRe.MatchString(host) {
			return errors.New("host 无效")
		}
		_, err := c.Query(ctx, fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY '%s';", user, host, password))
		return err
	case "postgres":
		_, err := c.Query(ctx, fmt.Sprintf(`ALTER ROLE "%s" PASSWORD '%s';`, user, password))
		return err
	case "mongodb":
		return c.mongoSetPassword(ctx, user, host, password)
	}
	return errors.New("不支持")
}

func (c Client) DropUser(ctx context.Context, user, host string) error {
	if err := ValidName(user); err != nil {
		return err
	}
	if user == c.Inst.Username {
		return errors.New("不能删除 OpsHub 正在使用的管理员账号")
	}
	switch c.Inst.Type {
	case "mysql":
		if !hostRe.MatchString(host) {
			return errors.New("host 无效")
		}
		_, err := c.Query(ctx, fmt.Sprintf("DROP USER '%s'@'%s';", user, host))
		return err
	case "postgres":
		_, err := c.Query(ctx, fmt.Sprintf(`DROP ROLE "%s";`, user))
		return err
	case "mongodb":
		return c.mongoDropUser(ctx, user, host)
	}
	return errors.New("不支持")
}

// RestoreScript returns a shell script that loads "$OPSHUB_FILE" (.gz or
// plain SQL) into "$OPSHUB_DB". Variables come from ShellEnv plus
// OPSHUB_FILE / OPSHUB_DB.
//
// For gzip archives it validates integrity with `gzip -t` before piping and
// propagates decompress/read failures even under POSIX /bin/sh without pipefail.
func (c Client) RestoreScript() (string, error) {
	var load string
	switch c.Inst.Type {
	case "mysql":
		load = c.ShellPrefix("mysql") + ` "$OPSHUB_DB"`
	case "postgres":
		load = c.ShellPrefix("psql") + ` -d "$OPSHUB_DB" -v ON_ERROR_STOP=1 -q`
	default:
		return "", errors.New("Redis 暂不支持在线恢复，请下载备份后手动替换 dump.rdb")
	}
	return `set -e
(set -o pipefail) 2>/dev/null && set -o pipefail
rcfile="${OPSHUB_FILE}.gzrc"
trap 'rm -f "$rcfile"' EXIT
case "$OPSHUB_FILE" in
  *.gz) gzip -t "$OPSHUB_FILE" ;;
esac
{
  case "$OPSHUB_FILE" in
    *.gz) gunzip -c "$OPSHUB_FILE" ;;
    *) cat "$OPSHUB_FILE" ;;
  esac
  echo $? > "$rcfile"
} | ` + load + `
rc=$(cat "$rcfile" 2>/dev/null || echo 1)
[ "$rc" = "0" ] || exit "$rc"
`, nil
}

// FirstLine returns the first non-empty line, for short error messages.
func FirstLine(b []byte) string {
	for _, l := range bytes.Split(b, []byte("\n")) {
		if s := strings.TrimSpace(string(l)); s != "" {
			return s
		}
	}
	return ""
}
