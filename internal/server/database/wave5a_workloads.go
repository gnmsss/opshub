package database

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"opshub/internal/server/remote"
)

// execWithTimeout runs tool with an explicit timeout and returns stdout.
// For MySQL/MariaDB instances, if `mysql` is absent (e.g. MariaDB 11+ images
// that dropped the legacy `mysql` symlink), it transparently retries with
// `mariadb`.
func (c Client) execWithTimeout(ctx context.Context, tool string, args []string, stdin string, timeout time.Duration) (string, error) {
	argv, env := c.Argv(tool, args...)
	res, err := remote.Exec(ctx, c.Ctrl, argv, env, []byte(stdin), timeout)
	if err != nil {
		if c.Inst != nil && c.Inst.Type == "mysql" {
			if alt := mysqlFallbackTool(tool); alt != "" && isMissingBinaryFailure(0, err.Error()) {
				altArgv, altEnv := c.Argv(alt, args...)
				if altRes, altErr := remote.Exec(ctx, c.Ctrl, altArgv, altEnv, []byte(stdin), timeout); altErr == nil {
					res, err = altRes, nil
				} else {
					return "", altErr
				}
			}
		}
		if err != nil {
			return "", err
		}
	}
	if res.ExitCode != 0 && c.Inst != nil && c.Inst.Type == "mysql" {
		if alt := mysqlFallbackTool(tool); alt != "" && isMissingBinaryFailure(res.ExitCode, string(res.Stderr)) {
			altArgv, altEnv := c.Argv(alt, args...)
			if altRes, altErr := remote.Exec(ctx, c.Ctrl, altArgv, altEnv, []byte(stdin), timeout); altErr == nil {
				res = altRes
			} else {
				return "", altErr
			}
		}
	}
	if res.ExitCode != 0 {
		msg := cleanStderr(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(string(res.Stdout))
		}
		return "", fmt.Errorf("%s", msg)
	}
	return string(res.Stdout), nil
}

func (c Client) queryPostgresDB(ctx context.Context, dbName, sql string) ([][]string, error) {
	out, err := c.exec(ctx, "psql", []string{"-d", dbName, "-At", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-q"}, sql)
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

// ---- MongoDB Management (PRD 8.3) ----

var mongoSystem = map[string]bool{"admin": true, "local": true, "config": true}

func (c Client) mongoAuthSource() string {
	if s := strings.TrimSpace(c.Inst.AuthSource); s != "" {
		return s
	}
	return "admin"
}

// mongoEval executes a JavaScript snippet via `mongosh --quiet --norc --eval <script>`
// (never stdin, which triggers interactive REPL `test>` prompts in mongosh 2.x).
// Credentials are ALWAYS passed via environment variables (OPSHUB_MONGO_PASS)
// and authenticated inside the script so passwords NEVER appear in process argv!
func (c Client) mongoEval(ctx context.Context, script string, extraEnv ...string) (string, error) {
	var env []string
	var passEnvNames []string
	if c.Inst.Username != "" {
		env = append(env, "OPSHUB_MONGO_USER="+c.Inst.Username)
		passEnvNames = append(passEnvNames, "OPSHUB_MONGO_USER")
	}
	if c.Password != "" {
		env = append(env, "OPSHUB_MONGO_PASS="+c.Password)
		passEnvNames = append(passEnvNames, "OPSHUB_MONGO_PASS")
	}
	env = append(env, "OPSHUB_MONGO_AUTHDB="+c.mongoAuthSource())
	passEnvNames = append(passEnvNames, "OPSHUB_MONGO_AUTHDB")
	for _, kv := range extraEnv {
		if k, _, ok := strings.Cut(kv, "="); ok && k != "" {
			env = append(env, kv)
			passEnvNames = append(passEnvNames, k)
		}
	}

	var fullScript strings.Builder
	if c.Inst.Username != "" && c.Password != "" {
		fullScript.WriteString("if (!db.getSiblingDB(process.env.OPSHUB_MONGO_AUTHDB).auth(process.env.OPSHUB_MONGO_USER, process.env.OPSHUB_MONGO_PASS)) { throw new Error('MongoDB authentication failed'); }\n")
	}
	fullScript.WriteString(script)
	evalScript := strings.TrimSpace(fullScript.String())

	var argv []string
	if c.Inst.Mode == "container" {
		argv = []string{"docker", "exec"}
		for _, name := range passEnvNames {
			argv = append(argv, "-e", name)
		}
		argv = append(argv, c.Inst.Container, "mongosh", "--quiet", "--norc", "--eval", evalScript)
	} else {
		argv = []string{"mongosh", "--quiet", "--norc", "--host", c.Inst.Host, "--port", strconv.Itoa(c.Inst.Port), "--eval", evalScript}
	}

	res, err := remote.Exec(ctx, c.Ctrl, argv, env, nil, 2*time.Minute)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		msg := cleanStderr(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(string(res.Stdout))
		}
		return "", fmt.Errorf("%s", msg)
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// cleanMongoOutputLine strips stray REPL prompts (e.g. `test>`, `rs0 [primary]>`)
// and returns the last meaningful output line.
func cleanMongoOutputLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		s := strings.TrimSpace(lines[i])
		if s == "" || strings.HasSuffix(s, ">") {
			continue
		}
		return s
	}
	return ""
}

// extractMongoJSON finds the last valid JSON object/array line in mongosh stdout,
// safely ignoring any stray non-JSON preamble or REPL prompt lines.
func extractMongoJSON(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		s := strings.TrimSpace(lines[i])
		if s == "" || strings.HasSuffix(s, ">") {
			continue
		}
		if (strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")) && json.Valid([]byte(s)) {
			return s
		}
	}
	return cleanMongoOutputLine(out)
}

func (c Client) mongoPing(ctx context.Context) (string, error) {
	out, err := c.mongoEval(ctx, "print(db.version());")
	if err != nil {
		return "", err
	}
	ver := cleanMongoOutputLine(out)
	if ver == "" {
		return "", errors.New("无法获取 MongoDB 版本")
	}
	return ver, nil
}

// mongoInt64 unmarshals numeric fields emitted by mongosh across versions,
// supporting plain JSON numbers, numeric strings, Extended JSON ($numberLong /
// $numberInt / $numberDouble), and BSON Long objects ({"high":0,"low":102400,"unsigned":false}).
type mongoInt64 int64

func (m *mongoInt64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*m = 0
		return nil
	}
	// 1. Plain JSON number (integer or float).
	if trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9') {
		if i, err := strconv.ParseInt(string(trimmed), 10, 64); err == nil {
			*m = mongoInt64(i)
			return nil
		}
		if f, err := strconv.ParseFloat(string(trimmed), 64); err == nil {
			*m = mongoInt64(f)
			return nil
		}
		return fmt.Errorf("invalid mongo numeric value %q", string(trimmed))
	}
	// 2. Quoted numeric string.
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*m = 0
			return nil
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			*m = mongoInt64(i)
			return nil
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			*m = mongoInt64(f)
			return nil
		}
		return fmt.Errorf("invalid mongo numeric string %q", s)
	}
	// 3. BSON Long object or Extended JSON numeric wrapper.
	if trimmed[0] == '{' {
		var obj struct {
			High         *int64 `json:"high"`
			Low          *int64 `json:"low"`
			Unsigned     bool   `json:"unsigned"`
			NumberLong   string `json:"$numberLong"`
			NumberInt    string `json:"$numberInt"`
			NumberDouble string `json:"$numberDouble"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return err
		}
		if obj.Low != nil || obj.High != nil {
			var hi, lo int64
			if obj.High != nil {
				hi = *obj.High
			}
			if obj.Low != nil {
				lo = *obj.Low
			}
			if obj.Unsigned {
				u := (uint64(uint32(hi)) << 32) | uint64(uint32(lo))
				if u > math.MaxInt64 {
					*m = mongoInt64(math.MaxInt64)
				} else {
					*m = mongoInt64(u)
				}
				return nil
			}
			*m = mongoInt64((int64(int32(hi)) << 32) | int64(uint32(lo)))
			return nil
		}
		for _, s := range []string{obj.NumberLong, obj.NumberInt, obj.NumberDouble} {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if i, err := strconv.ParseInt(s, 10, 64); err == nil {
				*m = mongoInt64(i)
				return nil
			}
			if f, err := strconv.ParseFloat(s, 64); err == nil {
				*m = mongoInt64(f)
				return nil
			}
			return fmt.Errorf("invalid mongo extended numeric value %q", s)
		}
		*m = 0
		return nil
	}
	return fmt.Errorf("unsupported mongo numeric JSON %s", string(trimmed))
}

func (c Client) mongoDatabases(ctx context.Context) ([]Database, error) {
	script := `const dbs = (db.adminCommand({listDatabases: 1}).databases || []).map(d => ({ name: String(d.name || ''), sizeOnDisk: Number(d.sizeOnDisk || 0) }));
print(JSON.stringify(dbs));`
	out, err := c.mongoEval(ctx, script)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Name       string     `json:"name"`
		SizeOnDisk mongoInt64 `json:"sizeOnDisk"`
	}
	if err := json.Unmarshal([]byte(extractMongoJSON(out)), &raw); err != nil {
		return nil, fmt.Errorf("解析 MongoDB 数据库列表失败：%w", err)
	}
	dbs := make([]Database, 0, len(raw))
	for _, r := range raw {
		dbs = append(dbs, Database{
			Name:   r.Name,
			Size:   int64(r.SizeOnDisk),
			System: mongoSystem[r.Name],
		})
	}
	return dbs, nil
}

func (c Client) mongoCollections(ctx context.Context, dbName string) ([]TableInfo, error) {
	if err := ValidName(dbName); err != nil {
		return nil, err
	}
	script := `const d = db.getSiblingDB(process.env.OPSHUB_TARGET_DB);
const names = d.getCollectionNames().sort();
const res = names.map(n => {
  let st = {};
  try { st = d.getCollection(n).stats(); } catch (e) {}
  return { name: n, rows: Number(st.count || 0), size: Number(st.size || 0), engine: 'wiredTiger' };
});
print(JSON.stringify(res));`
	out, err := c.mongoEval(ctx, script, "OPSHUB_TARGET_DB="+dbName)
	if err != nil {
		return nil, err
	}
	var res []TableInfo
	if err := json.Unmarshal([]byte(extractMongoJSON(out)), &res); err != nil {
		return nil, err
	}
	return res, nil
}

func (c Client) mongoUsers(ctx context.Context) ([]User, error) {
	script := `const res = [];
const dbs = (db.adminCommand({listDatabases: 1}).databases || []).map(x => x.name);
if (dbs.indexOf('admin') === -1) dbs.unshift('admin');
for (const dn of dbs) {
  try {
    const u = db.getSiblingDB(dn).getUsers();
    const list = Array.isArray(u) ? u : (u && u.users ? u.users : []);
    for (const item of list) {
      res.push({ name: item.user, host: item.db || dn, system: dn === 'admin' && item.user === process.env.OPSHUB_MONGO_USER });
    }
  } catch (e) {}
}
print(JSON.stringify(res));`
	out, err := c.mongoEval(ctx, script)
	if err != nil {
		return nil, err
	}
	var users []User
	if err := json.Unmarshal([]byte(extractMongoJSON(out)), &users); err != nil {
		return nil, err
	}
	return users, nil
}

func (c Client) mongoCreateDatabase(ctx context.Context, name, user, password string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if mongoSystem[name] {
		return errors.New("不能使用系统数据库名")
	}
	extra := []string{"OPSHUB_TARGET_DB=" + name}
	script := `const d = db.getSiblingDB(process.env.OPSHUB_TARGET_DB);
d.createCollection('_opshub_init');`
	if user != "" {
		if err := ValidName(user); err != nil {
			return err
		}
		if err := ValidPassword(password); err != nil {
			return err
		}
		extra = append(extra, "OPSHUB_NEW_USER="+user, "OPSHUB_NEW_PASS="+password)
		script += `
d.createUser({ user: process.env.OPSHUB_NEW_USER, pwd: process.env.OPSHUB_NEW_PASS, roles: [{ role: 'readWrite', db: process.env.OPSHUB_TARGET_DB }] });`
	}
	_, err := c.mongoEval(ctx, script, extra...)
	return err
}

func (c Client) mongoDropDatabase(ctx context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if mongoSystem[name] {
		return errors.New("不能删除系统数据库")
	}
	_, err := c.mongoEval(ctx, `db.getSiblingDB(process.env.OPSHUB_TARGET_DB).dropDatabase();`, "OPSHUB_TARGET_DB="+name)
	return err
}

// CreateUser creates a database user (supports MongoDB roles + MySQL/PostgreSQL).
func (c Client) CreateUser(ctx context.Context, dbName, user, host, password string, roles []string) error {
	if err := ValidName(user); err != nil {
		return err
	}
	if err := ValidPassword(password); err != nil {
		return err
	}
	switch c.Inst.Type {
	case "mongodb":
		if dbName == "" {
			dbName = "admin"
		}
		if err := ValidName(dbName); err != nil {
			return err
		}
		if len(roles) == 0 {
			roles = []string{"readWrite"}
		}
		roleObjs := make([]map[string]string, 0, len(roles))
		for _, r := range roles {
			r = strings.TrimSpace(r)
			if !nameRe.MatchString(r) {
				return fmt.Errorf("角色名称无效：%q", r)
			}
			roleObjs = append(roleObjs, map[string]string{"role": r, "db": dbName})
		}
		rolesJSON, _ := json.Marshal(roleObjs)
		script := `const d = db.getSiblingDB(process.env.OPSHUB_TARGET_DB);
d.createUser({ user: process.env.OPSHUB_NEW_USER, pwd: process.env.OPSHUB_NEW_PASS, roles: JSON.parse(process.env.OPSHUB_NEW_ROLES) });`
		_, err := c.mongoEval(ctx, script,
			"OPSHUB_TARGET_DB="+dbName,
			"OPSHUB_NEW_USER="+user,
			"OPSHUB_NEW_PASS="+password,
			"OPSHUB_NEW_ROLES="+string(rolesJSON))
		return err
	case "mysql":
		if host == "" {
			host = "%"
		}
		if !hostRe.MatchString(host) {
			return errors.New("host 无效")
		}
		sql := fmt.Sprintf("CREATE USER '%s'@'%s' IDENTIFIED BY '%s';\n", user, host, password)
		if dbName != "" {
			if err := ValidName(dbName); err != nil {
				return err
			}
			sql += fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%s';\nFLUSH PRIVILEGES;\n", dbName, user, host)
		}
		_, err := c.Query(ctx, sql)
		return err
	case "postgres":
		sql := fmt.Sprintf(`CREATE ROLE "%s" LOGIN PASSWORD '%s';`, user, password)
		_, err := c.Query(ctx, sql)
		return err
	default:
		return errors.New("该数据库类型不支持用户管理")
	}
}

func (c Client) mongoSetPassword(ctx context.Context, user, dbName, password string) error {
	if dbName == "" {
		dbName = c.mongoAuthSource()
	}
	if err := ValidName(dbName); err != nil {
		return err
	}
	_, err := c.mongoEval(ctx, `db.getSiblingDB(process.env.OPSHUB_TARGET_DB).changeUserPassword(process.env.OPSHUB_NEW_USER, process.env.OPSHUB_NEW_PASS);`,
		"OPSHUB_TARGET_DB="+dbName, "OPSHUB_NEW_USER="+user, "OPSHUB_NEW_PASS="+password)
	return err
}

func (c Client) mongoDropUser(ctx context.Context, user, dbName string) error {
	if dbName == "" {
		dbName = c.mongoAuthSource()
	}
	if err := ValidName(dbName); err != nil {
		return err
	}
	_, err := c.mongoEval(ctx, `db.getSiblingDB(process.env.OPSHUB_TARGET_DB).dropUser(process.env.OPSHUB_DEL_USER);`,
		"OPSHUB_TARGET_DB="+dbName, "OPSHUB_DEL_USER="+user)
	return err
}

// ---- Online Redis SCAN Key Browser (PRD 8.4, TC-W5-010) ----
// HARD QA RED LINE: NEVER issue `KEYS *` — strictly use `SCAN <cursor> MATCH <pattern> COUNT <count>`.

type RedisKeyEntry struct {
	Key  string `json:"key"`
	Type string `json:"type"`
	TTL  int64  `json:"ttl"` // -1 = persistent, -2 = missing, >=0 seconds
}

type RedisScanResult struct {
	DB         int             `json:"db"`
	Cursor     string          `json:"cursor"`
	NextCursor string          `json:"next_cursor"`
	Pattern    string          `json:"pattern"`
	Count      int             `json:"count"`
	Keys       []RedisKeyEntry `json:"keys"`
}

type RedisKeyDetail struct {
	DB     int    `json:"db"`
	Key    string `json:"key"`
	Type   string `json:"type"`
	TTL    int64  `json:"ttl"`
	Length int64  `json:"length"`
	Value  any    `json:"value"`
}

type RedisSetKeyRequest struct {
	DB       int               `json:"db"`
	Key      string            `json:"key"`
	Type     string            `json:"type"` // string | hash | list | set | zset
	Value    string            `json:"value,omitempty"`
	Hash     map[string]string `json:"hash,omitempty"`
	Items    []string          `json:"items,omitempty"`
	ZMembers []RedisZMember    `json:"zmembers,omitempty"`
	TTL      *int64            `json:"ttl,omitempty"`      // >0: EXPIRE seconds, -1: PERSIST
	TTLOnly  bool              `json:"ttl_only,omitempty"` // update TTL without altering value
}

type RedisZMember struct {
	Score  float64 `json:"score"`
	Member string  `json:"member"`
}

func validateRedisDB(db int) error {
	if db < 0 || db > 15 {
		return errors.New("Redis 数据库索引必须在 0-15 之间")
	}
	return nil
}

func validateRedisKey(key string) error {
	if key == "" || len(key) > 512 || strings.ContainsAny(key, "\x00\r\n") {
		return errors.New("Redis Key 无效")
	}
	return nil
}

// RedisScanKeys browses Redis keys strictly via non-blocking `SCAN`.
// It NEVER invokes `KEYS`.
func (c Client) RedisScanKeys(ctx context.Context, db int, cursor, pattern string, count int) (*RedisScanResult, error) {
	if c.Inst.Type != "redis" {
		return nil, errors.New("仅支持 Redis 实例")
	}
	if err := validateRedisDB(db); err != nil {
		return nil, err
	}
	cursor = strings.TrimSpace(cursor)
	if cursor == "" {
		cursor = "0"
	}
	if _, err := strconv.ParseUint(cursor, 10, 64); err != nil {
		return nil, errors.New("SCAN cursor 必须是非负整数")
	}
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		pattern = "*"
	}
	if len(pattern) > 256 || strings.ContainsAny(pattern, "\x00\r\n") {
		return nil, errors.New("匹配模式无效")
	}
	if count <= 0 {
		count = 50
	}
	if count > 200 {
		count = 200
	}

	out, err := c.Redis(ctx, "-n", strconv.Itoa(db), "--raw", "SCAN", cursor, "MATCH", pattern, "COUNT", strconv.Itoa(count))
	if err != nil {
		return nil, err
	}
	lines := splitRawLines(out)
	nextCursor := "0"
	var keyNames []string
	if len(lines) > 0 {
		nextCursor = strings.TrimSpace(lines[0])
		seen := map[string]bool{}
		for _, k := range lines[1:] {
			if k != "" && !seen[k] {
				seen[k] = true
				keyNames = append(keyNames, k)
			}
		}
	}

	entries := make([]RedisKeyEntry, 0, len(keyNames))
	for _, k := range keyNames {
		typ, _ := c.Redis(ctx, "-n", strconv.Itoa(db), "--raw", "TYPE", k)
		ttlRaw, _ := c.Redis(ctx, "-n", strconv.Itoa(db), "--raw", "TTL", k)
		ttl, _ := strconv.ParseInt(strings.TrimSpace(ttlRaw), 10, 64)
		entries = append(entries, RedisKeyEntry{
			Key:  k,
			Type: strings.TrimSpace(typ),
			TTL:  ttl,
		})
	}
	return &RedisScanResult{
		DB:         db,
		Cursor:     cursor,
		NextCursor: nextCursor,
		Pattern:    pattern,
		Count:      count,
		Keys:       entries,
	}, nil
}

// RedisGetKey inspects a single key's type, TTL, and bounded value preview.
func (c Client) RedisGetKey(ctx context.Context, db int, key string) (*RedisKeyDetail, error) {
	if c.Inst.Type != "redis" {
		return nil, errors.New("仅支持 Redis 实例")
	}
	if err := validateRedisDB(db); err != nil {
		return nil, err
	}
	if err := validateRedisKey(key); err != nil {
		return nil, err
	}
	dbStr := strconv.Itoa(db)
	typRaw, err := c.Redis(ctx, "-n", dbStr, "--raw", "TYPE", key)
	if err != nil {
		return nil, err
	}
	typ := strings.TrimSpace(typRaw)
	if typ == "" || typ == "none" {
		return nil, errors.New("Key 不存在")
	}
	ttlRaw, _ := c.Redis(ctx, "-n", dbStr, "--raw", "TTL", key)
	ttl, _ := strconv.ParseInt(strings.TrimSpace(ttlRaw), 10, 64)

	detail := &RedisKeyDetail{DB: db, Key: key, Type: typ, TTL: ttl}
	switch typ {
	case "string":
		val, err := c.Redis(ctx, "-n", dbStr, "--raw", "GETRANGE", key, "0", "65535")
		if err != nil {
			return nil, err
		}
		lenRaw, _ := c.Redis(ctx, "-n", dbStr, "--raw", "STRLEN", key)
		detail.Length, _ = strconv.ParseInt(strings.TrimSpace(lenRaw), 10, 64)
		detail.Value = strings.TrimSuffix(val, "\n")
	case "hash":
		lenRaw, _ := c.Redis(ctx, "-n", dbStr, "--raw", "HLEN", key)
		detail.Length, _ = strconv.ParseInt(strings.TrimSpace(lenRaw), 10, 64)
		raw, err := c.Redis(ctx, "-n", dbStr, "--raw", "HSCAN", key, "0", "COUNT", "100")
		if err != nil {
			return nil, err
		}
		lines := splitRawLines(raw)
		m := map[string]string{}
		for i := 1; i+1 < len(lines); i += 2 {
			m[lines[i]] = lines[i+1]
		}
		detail.Value = m
	case "list":
		lenRaw, _ := c.Redis(ctx, "-n", dbStr, "--raw", "LLEN", key)
		detail.Length, _ = strconv.ParseInt(strings.TrimSpace(lenRaw), 10, 64)
		raw, err := c.Redis(ctx, "-n", dbStr, "--raw", "LRANGE", key, "0", "99")
		if err != nil {
			return nil, err
		}
		detail.Value = splitRawLines(raw)
	case "set":
		lenRaw, _ := c.Redis(ctx, "-n", dbStr, "--raw", "SCARD", key)
		detail.Length, _ = strconv.ParseInt(strings.TrimSpace(lenRaw), 10, 64)
		raw, err := c.Redis(ctx, "-n", dbStr, "--raw", "SSCAN", key, "0", "COUNT", "100")
		if err != nil {
			return nil, err
		}
		lines := splitRawLines(raw)
		if len(lines) > 1 {
			detail.Value = lines[1:]
		} else {
			detail.Value = []string{}
		}
	case "zset":
		lenRaw, _ := c.Redis(ctx, "-n", dbStr, "--raw", "ZCARD", key)
		detail.Length, _ = strconv.ParseInt(strings.TrimSpace(lenRaw), 10, 64)
		raw, err := c.Redis(ctx, "-n", dbStr, "--raw", "ZRANGE", key, "0", "99", "WITHSCORES")
		if err != nil {
			return nil, err
		}
		lines := splitRawLines(raw)
		z := make([]RedisZMember, 0, len(lines)/2)
		for i := 0; i+1 < len(lines); i += 2 {
			sc, _ := strconv.ParseFloat(lines[i+1], 64)
			z = append(z, RedisZMember{Member: lines[i], Score: sc})
		}
		detail.Value = z
	default:
		detail.Value = nil
	}
	return detail, nil
}

// RedisSetKey creates/updates a key's value and/or TTL.
func (c Client) RedisSetKey(ctx context.Context, req RedisSetKeyRequest) error {
	if c.Inst.Type != "redis" {
		return errors.New("仅支持 Redis 实例")
	}
	if err := validateRedisDB(req.DB); err != nil {
		return err
	}
	if err := validateRedisKey(req.Key); err != nil {
		return err
	}
	dbStr := strconv.Itoa(req.DB)
	if !req.TTLOnly {
		typ := strings.ToLower(strings.TrimSpace(req.Type))
		if typ == "" {
			typ = "string"
		}
		switch typ {
		case "string":
			if _, err := c.Redis(ctx, "-n", dbStr, "SET", req.Key, req.Value); err != nil {
				return err
			}
		case "hash":
			if len(req.Hash) == 0 {
				return errors.New("hash 至少包含一个字段")
			}
			args := []string{"-n", dbStr, "HSET", req.Key}
			for k, v := range req.Hash {
				args = append(args, k, v)
			}
			if _, err := c.Redis(ctx, args...); err != nil {
				return err
			}
		case "list":
			if len(req.Items) == 0 {
				return errors.New("list 至少包含一个元素")
			}
			args := append([]string{"-n", dbStr, "RPUSH", req.Key}, req.Items...)
			if _, err := c.Redis(ctx, args...); err != nil {
				return err
			}
		case "set":
			if len(req.Items) == 0 {
				return errors.New("set 至少包含一个成员")
			}
			args := append([]string{"-n", dbStr, "SADD", req.Key}, req.Items...)
			if _, err := c.Redis(ctx, args...); err != nil {
				return err
			}
		case "zset":
			if len(req.ZMembers) == 0 {
				return errors.New("zset 至少包含一个成员")
			}
			args := []string{"-n", dbStr, "ZADD", req.Key}
			for _, zm := range req.ZMembers {
				args = append(args, strconv.FormatFloat(zm.Score, 'f', -1, 64), zm.Member)
			}
			if _, err := c.Redis(ctx, args...); err != nil {
				return err
			}
		default:
			return fmt.Errorf("不支持的 Redis 数据类型 %q", typ)
		}
	}
	if req.TTL != nil {
		if *req.TTL < 0 {
			if _, err := c.Redis(ctx, "-n", dbStr, "PERSIST", req.Key); err != nil {
				return err
			}
		} else {
			if _, err := c.Redis(ctx, "-n", dbStr, "EXPIRE", req.Key, strconv.FormatInt(*req.TTL, 10)); err != nil {
				return err
			}
		}
	}
	return nil
}

// RedisDeleteKey deletes a single Redis key.
func (c Client) RedisDeleteKey(ctx context.Context, db int, key string) (int64, error) {
	if c.Inst.Type != "redis" {
		return 0, errors.New("仅支持 Redis 实例")
	}
	if err := validateRedisDB(db); err != nil {
		return 0, err
	}
	if err := validateRedisKey(key); err != nil {
		return 0, err
	}
	out, err := c.Redis(ctx, "-n", strconv.Itoa(db), "--raw", "DEL", key)
	if err != nil {
		return 0, err
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return n, nil
}

// ---- Database Metrics & Slow Logs (PRD 8.5-CE) ----

type InstanceMetrics struct {
	Type               string  `json:"type"`
	UptimeSeconds      int64   `json:"uptime_seconds"`
	Connections        int64   `json:"connections"`
	MaxConnections     int64   `json:"max_connections,omitempty"`
	QPS                float64 `json:"qps"`
	BufferPoolHitRatio float64 `json:"buffer_pool_hit_ratio,omitempty"`
	MemoryUsedBytes    int64   `json:"memory_used_bytes,omitempty"`
	MemoryHuman        string  `json:"memory_human,omitempty"`
	TableLocksWaited   int64   `json:"table_locks_waited,omitempty"`
	CollectedAt        int64   `json:"collected_at"`
}

type SlowLogEntry struct {
	ID         string  `json:"id,omitempty"`
	Timestamp  int64   `json:"timestamp,omitempty"`
	DurationMS float64 `json:"duration_ms"`
	Database   string  `json:"database,omitempty"`
	User       string  `json:"user,omitempty"`
	Query      string  `json:"query"`
	Count      int64   `json:"count,omitempty"`
}

func (c Client) Metrics(ctx context.Context) (*InstanceMetrics, error) {
	m := &InstanceMetrics{Type: c.Inst.Type, CollectedAt: time.Now().Unix()}
	switch c.Inst.Type {
	case "mysql":
		rows, err := c.Query(ctx, `SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime','Threads_connected','Questions','Innodb_buffer_pool_read_requests','Innodb_buffer_pool_reads','Table_locks_waited');`)
		if err != nil {
			return nil, err
		}
		st := map[string]float64{}
		for _, r := range rows {
			if len(r) >= 2 {
				st[r[0]], _ = strconv.ParseFloat(r[1], 64)
			}
		}
		varRows, _ := c.Query(ctx, `SHOW GLOBAL VARIABLES WHERE Variable_name IN ('max_connections','innodb_buffer_pool_size');`)
		for _, r := range varRows {
			if len(r) >= 2 {
				if r[0] == "max_connections" {
					m.MaxConnections, _ = strconv.ParseInt(r[1], 10, 64)
				} else if r[0] == "innodb_buffer_pool_size" {
					m.MemoryUsedBytes, _ = strconv.ParseInt(r[1], 10, 64)
				}
			}
		}
		m.UptimeSeconds = int64(st["Uptime"])
		m.Connections = int64(st["Threads_connected"])
		m.TableLocksWaited = int64(st["Table_locks_waited"])
		if st["Uptime"] > 0 {
			m.QPS = st["Questions"] / st["Uptime"]
		}
		if reqs := st["Innodb_buffer_pool_read_requests"]; reqs > 0 {
			reads := st["Innodb_buffer_pool_reads"]
			m.BufferPoolHitRatio = ((reqs - reads) / reqs) * 100
		}
	case "postgres":
		rows, err := c.Query(ctx, `SELECT
			COALESCE(EXTRACT(EPOCH FROM (now() - pg_postmaster_start_time()))::bigint, 0),
			(SELECT count(*) FROM pg_stat_activity),
			(SELECT setting::bigint FROM pg_settings WHERE name = 'max_connections'),
			COALESCE((SELECT SUM(xact_commit + xact_rollback) FROM pg_stat_database), 0),
			COALESCE((SELECT CASE WHEN SUM(blks_hit + blks_read) > 0 THEN ROUND((SUM(blks_hit)::numeric * 100.0) / SUM(blks_hit + blks_read), 2) ELSE 100 END FROM pg_stat_database), 100),
			COALESCE((SELECT SUM(pg_database_size(datname)) FROM pg_database WHERE NOT datistemplate), 0);`)
		if err != nil {
			return nil, err
		}
		if len(rows) > 0 && len(rows[0]) >= 6 {
			r := rows[0]
			m.UptimeSeconds, _ = strconv.ParseInt(r[0], 10, 64)
			m.Connections, _ = strconv.ParseInt(r[1], 10, 64)
			m.MaxConnections, _ = strconv.ParseInt(r[2], 10, 64)
			xacts, _ := strconv.ParseFloat(r[3], 64)
			if m.UptimeSeconds > 0 {
				m.QPS = xacts / float64(m.UptimeSeconds)
			}
			m.BufferPoolHitRatio, _ = strconv.ParseFloat(r[4], 64)
			m.MemoryUsedBytes, _ = strconv.ParseInt(r[5], 10, 64)
		}
	case "redis":
		info, err := c.RedisInfo(ctx)
		if err != nil {
			return nil, err
		}
		m.UptimeSeconds, _ = strconv.ParseInt(info["uptime_in_seconds"], 10, 64)
		m.Connections, _ = strconv.ParseInt(info["connected_clients"], 10, 64)
		m.MaxConnections, _ = strconv.ParseInt(info["maxclients"], 10, 64)
		m.QPS, _ = strconv.ParseFloat(info["instantaneous_ops_per_sec"], 64)
		m.MemoryUsedBytes, _ = strconv.ParseInt(info["used_memory"], 10, 64)
		m.MemoryHuman = info["used_memory_human"]
		hits, _ := strconv.ParseFloat(info["keyspace_hits"], 64)
		misses, _ := strconv.ParseFloat(info["keyspace_misses"], 64)
		if hits+misses > 0 {
			m.BufferPoolHitRatio = (hits / (hits + misses)) * 100
		}
	case "mongodb":
		script := `const st = db.serverStatus();
print(JSON.stringify({
  uptime: Number(st.uptime || 0),
  connections: Number((st.connections && st.connections.current) || 0),
  max_connections: Number(((st.connections && st.connections.current) || 0) + ((st.connections && st.connections.available) || 0)),
  ops: Number(((st.opcounters && st.opcounters.query) || 0) + ((st.opcounters && st.opcounters.insert) || 0) + ((st.opcounters && st.opcounters.update) || 0) + ((st.opcounters && st.opcounters.delete) || 0)),
  mem_mb: Number((st.mem && st.mem.resident) || 0)
}));`
		out, err := c.mongoEval(ctx, script)
		if err != nil {
			return nil, err
		}
		var parsed struct {
			Uptime         int64   `json:"uptime"`
			Connections    int64   `json:"connections"`
			MaxConnections int64   `json:"max_connections"`
			Ops            float64 `json:"ops"`
			MemMB          int64   `json:"mem_mb"`
		}
		if err := json.Unmarshal([]byte(extractMongoJSON(out)), &parsed); err != nil {
			return nil, err
		}
		m.UptimeSeconds = parsed.Uptime
		m.Connections = parsed.Connections
		m.MaxConnections = parsed.MaxConnections
		if parsed.Uptime > 0 {
			m.QPS = parsed.Ops / float64(parsed.Uptime)
		}
		m.MemoryUsedBytes = parsed.MemMB * 1024 * 1024
		m.MemoryHuman = fmt.Sprintf("%d MiB", parsed.MemMB)
	default:
		return nil, fmt.Errorf("未知数据库类型 %q", c.Inst.Type)
	}
	return m, nil
}

func (c Client) SlowLogs(ctx context.Context, limit int) ([]SlowLogEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	entries := []SlowLogEntry{}
	switch c.Inst.Type {
	case "mysql":
		q := fmt.Sprintf(`SELECT COALESCE(SCHEMA_NAME, ''), COALESCE(DIGEST_TEXT, ''), ROUND(AVG_TIMER_WAIT / 1000000000, 2), COUNT_STAR
			FROM performance_schema.events_statements_summary_by_digest
			WHERE DIGEST_TEXT IS NOT NULL
			ORDER BY AVG_TIMER_WAIT DESC LIMIT %d;`, limit)
		rows, err := c.Query(ctx, q)
		if err != nil {
			// Fallback to mysql.slow_log table if performance_schema is disabled.
			fq := fmt.Sprintf(`SELECT COALESCE(db, ''), COALESCE(CONVERT(sql_text USING utf8mb4), ''), ROUND(TIME_TO_SEC(query_time)*1000, 2), 1
				FROM mysql.slow_log ORDER BY query_time DESC LIMIT %d;`, limit)
			rows, err = c.Query(ctx, fq)
			if err != nil {
				return entries, nil
			}
		}
		for _, r := range rows {
			if len(r) < 4 {
				continue
			}
			dur, _ := strconv.ParseFloat(r[2], 64)
			cnt, _ := strconv.ParseInt(r[3], 10, 64)
			entries = append(entries, SlowLogEntry{
				Database:   r[0],
				Query:      r[1],
				DurationMS: dur,
				Count:      cnt,
			})
		}
	case "postgres":
		q := fmt.Sprintf(`SELECT COALESCE(usename, ''), COALESCE(datname, ''), COALESCE(query, ''),
			ROUND(EXTRACT(EPOCH FROM (now() - query_start)) * 1000, 2)
			FROM pg_stat_activity
			WHERE state = 'active' AND query_start IS NOT NULL AND query NOT ILIKE '%%pg_stat_activity%%'
			ORDER BY query_start ASC LIMIT %d;`, limit)
		rows, err := c.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r) < 4 {
				continue
			}
			dur, _ := strconv.ParseFloat(r[3], 64)
			entries = append(entries, SlowLogEntry{
				User:       r[0],
				Database:   r[1],
				Query:      r[2],
				DurationMS: dur,
				Count:      1,
			})
		}
	case "redis":
		out, err := c.Redis(ctx, "SLOWLOG", "GET", strconv.Itoa(limit))
		if err != nil {
			return nil, err
		}
		entries = parseRedisSlowLog(out)
	case "mongodb":
		script := fmt.Sprintf(`const res = [];
const dbs = (db.adminCommand({listDatabases: 1}).databases || []).map(x => x.name);
for (const dn of dbs) {
  if (dn === 'local' || dn === 'config') continue;
  try {
    const cur = db.getSiblingDB(dn).system.profile.find({}).sort({millis: -1}).limit(%d);
    cur.forEach(doc => res.push({
      database: dn,
      duration_ms: Number(doc.millis || 0),
      timestamp: doc.ts ? Math.floor(doc.ts.getTime() / 1000) : 0,
      query: JSON.stringify(doc.command || doc.op || '')
    }));
  } catch (e) {}
}
res.sort((a, b) => b.duration_ms - a.duration_ms);
print(JSON.stringify(res.slice(0, %d)));`, limit, limit)
		out, err := c.mongoEval(ctx, script)
		if err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(extractMongoJSON(out)), &entries)
	default:
		return nil, fmt.Errorf("未知数据库类型 %q", c.Inst.Type)
	}
	return entries, nil
}

func parseRedisSlowLog(out string) []SlowLogEntry {
	entries := []SlowLogEntry{}
	var cur *SlowLogEntry
	var cmdParts []string
	flush := func() {
		if cur != nil {
			cur.Query = strings.Join(cmdParts, " ")
			entries = append(entries, *cur)
			cur = nil
			cmdParts = nil
		}
	}
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line == "(empty array)" {
			continue
		}
		// Standard redis-cli SLOWLOG GET output has top-level `1) 1) (integer) <id>`
		if strings.Contains(line, ") 1) (integer)") {
			flush()
			cur = &SlowLogEntry{}
			if idx := strings.LastIndex(line, "(integer)"); idx >= 0 {
				cur.ID = strings.TrimSpace(line[idx+len("(integer)"):])
			}
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(line, "2) (integer)") {
			tsStr := strings.TrimSpace(strings.TrimPrefix(line, "2) (integer)"))
			cur.Timestamp, _ = strconv.ParseInt(tsStr, 10, 64)
		} else if strings.HasPrefix(line, "3) (integer)") {
			usStr := strings.TrimSpace(strings.TrimPrefix(line, "3) (integer)"))
			us, _ := strconv.ParseFloat(usStr, 64)
			cur.DurationMS = us / 1000.0
		} else if strings.HasPrefix(line, "4) ") || strings.Contains(line, ") \"") {
			if start := strings.IndexByte(line, '"'); start >= 0 {
				if end := strings.LastIndexByte(line, '"'); end > start {
					cmdParts = append(cmdParts, line[start+1:end])
				}
			}
		}
	}
	flush()
	return entries
}

func splitRawLines(out string) []string {
	trimmed := strings.TrimRight(out, "\r\n")
	if trimmed == "" {
		return []string{}
	}
	parts := strings.Split(trimmed, "\n")
	for i := range parts {
		parts[i] = strings.TrimRight(parts[i], "\r")
	}
	return parts
}

func lastNonEmptyLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			return s
		}
	}
	return ""
}
