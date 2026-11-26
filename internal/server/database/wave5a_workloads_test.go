package database

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

type fakeExecStream struct {
	grpc.ClientStream
	msgs []*agentv1.ExecResponse
	idx  int
}

func (s *fakeExecStream) Recv() (*agentv1.ExecResponse, error) {
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}

type fakeDBControl struct {
	agentv1.AgentControlServiceClient
	mu      sync.Mutex
	calls   []*agentv1.ExecRequest
	handler func(req *agentv1.ExecRequest) (stdout string, stderr string, exit int32)
}

func (f *fakeDBControl) Exec(_ context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ExecClient, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	stdout, stderr, code := f.handler(req)
	msgs := []*agentv1.ExecResponse{}
	if stdout != "" {
		msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte(stdout)}})
	}
	if stderr != "" {
		msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(stderr)}})
	}
	msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: code}})
	return &fakeExecStream{msgs: msgs}, nil
}

func TestWave5ASQLConsoleLimit500AndViewerReadOnlyRedLines(t *testing.T) {
	// 1. Automatic LIMIT 500 wrapping/capping on SELECT queries.
	eff, analysis, err := PrepareBoundedSQL("SELECT id, name FROM users ORDER BY id", false, MaxSQLConsoleRows)
	if err != nil {
		t.Fatalf("expected viewer SELECT to succeed, got %v", err)
	}
	if !analysis.IsReadOnly {
		t.Fatal("expected SELECT to be classified read-only")
	}
	if !strings.HasSuffix(eff, "LIMIT 500") {
		t.Fatalf("expected automatic LIMIT 500, got %q", eff)
	}

	// Excessively large LIMIT (e.g. LIMIT 999999) MUST be capped to LIMIT 500!
	effBig, _, err := PrepareBoundedSQL("SELECT * FROM events LIMIT 999999", false, MaxSQLConsoleRows)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(effBig, "LIMIT 500") {
		t.Fatalf("expected huge LIMIT to be capped to LIMIT 500, got %q", effBig)
	}

	// Small explicit LIMIT (e.g. LIMIT 10) is preserved as-is.
	effSmall, _, err := PrepareBoundedSQL("SELECT * FROM users LIMIT 10;", false, MaxSQLConsoleRows)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if effSmall != "SELECT * FROM users LIMIT 10" {
		t.Fatalf("expected small LIMIT preserved, got %q", effSmall)
	}

	// Allowed read-only commands for viewer.
	for _, ro := range []string{
		"SHOW TABLES",
		"EXPLAIN SELECT * FROM users",
		"DESCRIBE users",
		"DESC users",
		"WITH active AS (SELECT * FROM users) SELECT * FROM active",
		"/* comment */ SELECT 1",
	} {
		if _, _, err := PrepareBoundedSQL(ro, false, MaxSQLConsoleRows); err != nil {
			t.Errorf("expected viewer read-only SQL %q to be allowed, got %v", ro, err)
		}
	}

	// HARD QA RED LINE: viewer MUST be strictly rejected on ALL mutating & multi-statement SQL!
	forbiddenForViewer := []string{
		"INSERT INTO users VALUES (1, 'a')",
		"UPDATE users SET role='owner'",
		"DELETE FROM users",
		"DROP TABLE users",
		"ALTER TABLE users ADD COLUMN x INT",
		"TRUNCATE TABLE users",
		"CREATE TABLE pwn (id INT)",
		"GRANT ALL ON *.* TO 'x'@'%'",
		"SET GLOBAL read_only = 0",
		"SELECT 1; DROP TABLE users",
		"SELECT 1; SELECT 2",
		"WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
		"SELECT * FROM users INTO OUTFILE '/tmp/pwn'",
	}
	for _, bad := range forbiddenForViewer {
		if _, _, err := PrepareBoundedSQL(bad, false, MaxSQLConsoleRows); !errors.Is(err, ErrSQLViewerWriteDenied) {
			t.Errorf("viewer SQL %q: got err=%v, want ErrSQLViewerWriteDenied", bad, err)
		}
	}

	// CSV export neutralizes formula injection and includes UTF-8 BOM.
	csvBytes := FormatSQLResultCSV(&SQLQueryResult{
		Columns: []string{"name", "formula"},
		Rows:    [][]string{{"alice", "=cmd|' /C calc'!A0"}, {"bob", "+1+1"}},
	})
	if len(csvBytes) < 3 || csvBytes[0] != 0xEF || csvBytes[1] != 0xBB || csvBytes[2] != 0xBF {
		t.Fatal("expected UTF-8 BOM in CSV output")
	}
	csvStr := string(csvBytes[3:])
	if !strings.Contains(csvStr, "'=cmd") || !strings.Contains(csvStr, "'+1+1") {
		t.Fatalf("expected CSV formula neutralization, got %q", csvStr)
	}
}

func TestWave5ARedisBrowserStrictlyUsesSCANAndNeverKEYS(t *testing.T) {
	ctrl := &fakeDBControl{
		handler: func(req *agentv1.ExecRequest) (string, string, int32) {
			// HARD QA RED LINE ASSERTION: KEYS command MUST NEVER be issued!
			for _, arg := range req.GetArgv() {
				if strings.EqualFold(arg, "KEYS") {
					t.Errorf("FORBIDDEN REDIS COMMAND ISSUED: %v", req.GetArgv())
				}
			}
			argv := req.GetArgv()
			joined := strings.Join(argv, " ")
			switch {
			case strings.Contains(joined, " SCAN 0 MATCH session:* COUNT 100"):
				return "42\nsession:1\nsession:2\n", "", 0
			case strings.Contains(joined, " SCAN 42 MATCH session:* COUNT 100"):
				return "0\nsession:3\n", "", 0
			case strings.Contains(joined, " TYPE "):
				return "string\n", "", 0
			case strings.Contains(joined, " TTL "):
				return "300\n", "", 0
			case strings.Contains(joined, " GETRANGE "):
				return "hello-world\n", "", 0
			case strings.Contains(joined, " STRLEN "):
				return "11\n", "", 0
			case strings.Contains(joined, " SET ") || strings.Contains(joined, " EXPIRE ") || strings.Contains(joined, " PERSIST "):
				return "OK\n", "", 0
			case strings.Contains(joined, " DEL "):
				return "1\n", "", 0
			default:
				return "", "unexpected cmd: " + joined, 1
			}
		},
	}

	c := Client{
		Inst:     &store.DBInstance{Type: "redis", Mode: "container", Container: "redis-1"},
		Password: "secret-redis-password",
		Ctrl:     ctrl,
	}
	ctx := context.Background()

	// Page 1 (cursor 0 -> next_cursor 42)
	p1, err := c.RedisScanKeys(ctx, 0, "0", "session:*", 100)
	if err != nil {
		t.Fatalf("RedisScanKeys page 1 failed: %v", err)
	}
	if p1.NextCursor != "42" || len(p1.Keys) != 2 || p1.Keys[0].Key != "session:1" || p1.Keys[0].TTL != 300 {
		t.Fatalf("unexpected scan page 1: %+v", p1)
	}
	// Page 2 (cursor 42 -> next_cursor 0)
	p2, err := c.RedisScanKeys(ctx, 0, p1.NextCursor, "session:*", 100)
	if err != nil || p2.NextCursor != "0" || len(p2.Keys) != 1 {
		t.Fatalf("unexpected scan page 2: %+v err=%v", p2, err)
	}

	// Inspect, edit value + TTL, and delete key.
	detail, err := c.RedisGetKey(ctx, 0, "session:1")
	if err != nil || detail.Type != "string" || detail.Value != "hello-world" {
		t.Fatalf("RedisGetKey failed: %+v err=%v", detail, err)
	}
	ttl := int64(600)
	if err := c.RedisSetKey(ctx, RedisSetKeyRequest{DB: 0, Key: "session:1", Type: "string", Value: "updated", TTL: &ttl}); err != nil {
		t.Fatalf("RedisSetKey failed: %v", err)
	}
	delN, err := c.RedisDeleteKey(ctx, 0, "session:1")
	if err != nil || delN != 1 {
		t.Fatalf("RedisDeleteKey failed: n=%d err=%v", delN, err)
	}

	// Verify password never appeared in argv and SCAN was used.
	sawScan := false
	for _, req := range ctrl.calls {
		for _, a := range req.GetArgv() {
			if strings.Contains(a, "secret-redis-password") {
				t.Fatalf("redis password leaked in argv: %v", req.GetArgv())
			}
			if strings.EqualFold(a, "SCAN") {
				sawScan = true
			}
			if strings.EqualFold(a, "KEYS") {
				t.Fatalf("KEYS command must NEVER be issued: %v", req.GetArgv())
			}
		}
	}
	if !sawScan {
		t.Fatal("expected SCAN command to be issued")
	}
}

func TestWave5AMongoDBDiscoveryManagementAndZeroArgvPassword(t *testing.T) {
	if got := DetectType("mongo:7.0"); got != "mongodb" {
		t.Fatalf("DetectType(mongo:7.0) = %q, want mongodb", got)
	}
	if err := ValidateInstance(&store.DBInstance{
		Type: "mongodb", Mode: "container", Container: "mongo7", Username: "root", AuthSource: "admin",
	}); err != nil {
		t.Fatalf("ValidateInstance mongodb failed: %v", err)
	}
	// Unauthenticated MongoDB instance should also validate cleanly.
	if err := ValidateInstance(&store.DBInstance{
		Type: "mongodb", Mode: "host", Host: "127.0.0.1", Port: 27017,
	}); err != nil {
		t.Fatalf("ValidateInstance unauthenticated mongodb failed: %v", err)
	}

	const secretPW = "MongoSuperSecret99!"
	ctrl := &fakeDBControl{
		handler: func(req *agentv1.ExecRequest) (string, string, int32) {
			if len(req.GetStdin()) != 0 {
				t.Errorf("mongosh must use --eval argv (not stdin which triggers REPL test> prompt), got stdin=%q", string(req.GetStdin()))
			}
			var evalScript string
			argv := req.GetArgv()
			for i, a := range argv {
				if strings.Contains(a, secretPW) {
					t.Errorf("MongoDB password leaked in process argv: %v", argv)
				}
				if a == "--eval" && i+1 < len(argv) {
					evalScript = argv[i+1]
				}
			}
			if evalScript == "" {
				t.Errorf("expected --eval <script> in mongosh argv, got %v", argv)
			}
			switch {
			case strings.Contains(evalScript, "db.version()"):
				// Simulate stray REPL prompt/preamble to verify parser resilience as well.
				return "test>\n7.0.14\ntest>\n", "", 0
			case strings.Contains(evalScript, "listDatabases"):
				if strings.Contains(evalScript, "getUsers") {
					return "test>\n" + `[{"name":"appuser","host":"appdb","system":false}]` + "\n", "", 0
				}
				return `[{"name":"admin","sizeOnDisk":40960},{"name":"appdb","sizeOnDisk":81920}]` + "\ntest>\n", "", 0
			case strings.Contains(evalScript, "getCollectionNames"):
				return `[{"name":"orders","rows":42,"size":8192,"engine":"wiredTiger"}]` + "\n", "", 0
			case strings.Contains(evalScript, "createCollection"):
				return "", "", 0
			case strings.Contains(evalScript, "dropDatabase"):
				return "", "", 0
			case strings.Contains(evalScript, "createUser"):
				return "", "", 0
			case strings.Contains(evalScript, "dropUser"):
				return "", "", 0
			case strings.Contains(evalScript, "serverStatus"):
				return "Warning: telemetry disabled\n" + `{"uptime":3600,"connections":12,"max_connections":500,"ops":7200,"mem_mb":256}` + "\ntest>\n", "", 0
			default:
				return "[]\n", "", 0
			}
		},
	}

	c := Client{
		Inst: &store.DBInstance{
			Type:       "mongodb",
			Mode:       "container",
			Container:  "mongo-7",
			Username:   "admin",
			AuthSource: "admin",
		},
		Password: secretPW,
		Ctrl:     ctrl,
	}
	ctx := context.Background()

	ver, err := c.Ping(ctx)
	if err != nil || ver != "7.0.14" {
		t.Fatalf("Ping mongodb failed: ver=%q err=%v", ver, err)
	}
	dbs, err := c.Databases(ctx)
	if err != nil || len(dbs) != 2 || !dbs[0].System || dbs[1].Name != "appdb" {
		t.Fatalf("Databases mongodb failed: %+v err=%v", dbs, err)
	}
	if err := c.CreateDatabase(ctx, "shopdb", "shopuser", "ShopPass123!"); err != nil {
		t.Fatalf("CreateDatabase mongodb failed: %v", err)
	}
	if err := c.DropDatabase(ctx, "admin"); err == nil {
		t.Fatal("expected dropping system database admin to be rejected")
	}
	if err := c.DropDatabase(ctx, "shopdb"); err != nil {
		t.Fatalf("DropDatabase mongodb failed: %v", err)
	}
	if err := c.CreateUser(ctx, "appdb", "reader1", "", "ReadPass123!", []string{"read"}); err != nil {
		t.Fatalf("CreateUser mongodb failed: %v", err)
	}
	users, err := c.Users(ctx)
	if err != nil || len(users) != 1 || users[0].Name != "appuser" {
		t.Fatalf("Users mongodb failed: %+v err=%v", users, err)
	}
	if err := c.DropUser(ctx, "reader1", "appdb"); err != nil {
		t.Fatalf("DropUser mongodb failed: %v", err)
	}
	metrics, err := c.Metrics(ctx)
	if err != nil || metrics.Connections != 12 || metrics.QPS != 2 {
		t.Fatalf("Metrics mongodb failed: %+v err=%v", metrics, err)
	}
	tables, err := c.Tables(ctx, "appdb")
	if err != nil || len(tables) != 1 || tables[0].Name != "orders" || tables[0].Rows != 42 {
		t.Fatalf("ListTables mongodb failed: %+v err=%v", tables, err)
	}
}

func TestWave5AMongoDatabasesBSONLongAndLargeInt64(t *testing.T) {
	// 1. Direct unit tests for mongoInt64 unmarshaling across all mongosh formats.
	cases := []struct {
		name string
		raw  string
		want int64
	}{
		{name: "bson_long_102400", raw: `{"high":0,"low":102400,"unsigned":false}`, want: 102400},
		{name: "plain_int", raw: `40960`, want: 40960},
		{name: "plain_float", raw: `81920.0`, want: 81920},
		{name: "string_int", raw: `"204800"`, want: 204800},
		{name: "bson_long_negative_signed_low_3gb", raw: `{"high":0,"low":-1294967296,"unsigned":false}`, want: 3000000000},
		{name: "bson_long_64bit_5gib", raw: `{"high":1,"low":1073741824,"unsigned":false}`, want: 5 * 1024 * 1024 * 1024},
		{name: "bson_long_max_int64", raw: `{"high":2147483647,"low":-1,"unsigned":false}`, want: math.MaxInt64},
		{name: "bson_long_unsigned_64bit", raw: `{"high":2,"low":512,"unsigned":true}`, want: (int64(2) << 32) | 512},
		{name: "extended_json_numberLong", raw: `{"$numberLong":"1099511627776"}`, want: 1099511627776},
		{name: "null_value", raw: `null`, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got mongoInt64
			if err := json.Unmarshal([]byte(tc.raw), &got); err != nil {
				t.Fatalf("Unmarshal(%s) failed: %v", tc.raw, err)
			}
			if int64(got) != tc.want {
				t.Fatalf("Unmarshal(%s) = %d, want %d", tc.raw, got, tc.want)
			}
		})
	}

	// 2. End-to-end mongoDatabases: verify JS converts Number(d.sizeOnDisk || 0) AND Go tolerates raw BSON Longs.
	var capturedEval string
	ctrl := &fakeDBControl{
		handler: func(req *agentv1.ExecRequest) (string, string, int32) {
			argv := req.GetArgv()
			for i, a := range argv {
				if a == "--eval" && i+1 < len(argv) {
					capturedEval = argv[i+1]
				}
			}
			return `[{"name":"admin","sizeOnDisk":{"high":0,"low":102400,"unsigned":false}},{"name":"analytics","sizeOnDisk":{"high":1,"low":1073741824,"unsigned":false}},{"name":"plain","sizeOnDisk":65536}]` + "\n", "", 0
		},
	}
	c := Client{
		Inst: &store.DBInstance{Type: "mongodb", Mode: "container", Container: "mongo7"},
		Ctrl: ctrl,
	}
	dbs, err := c.Databases(context.Background())
	if err != nil {
		t.Fatalf("Databases() failed on BSON Long payload: %v", err)
	}
	if !strings.Contains(capturedEval, "Number(d.sizeOnDisk || 0)") {
		t.Fatalf("expected mongoDatabases JS to explicitly coerce Number(d.sizeOnDisk || 0), got:\n%s", capturedEval)
	}
	if len(dbs) != 3 {
		t.Fatalf("expected 3 databases, got %+v", dbs)
	}
	if dbs[0].Name != "admin" || dbs[0].Size != 102400 || !dbs[0].System {
		t.Fatalf("unexpected dbs[0]: %+v", dbs[0])
	}
	if dbs[1].Name != "analytics" || dbs[1].Size != 5*1024*1024*1024 || dbs[1].System {
		t.Fatalf("unexpected dbs[1]: %+v", dbs[1])
	}
	if dbs[2].Name != "plain" || dbs[2].Size != 65536 || dbs[2].System {
		t.Fatalf("unexpected dbs[2]: %+v", dbs[2])
	}
}
