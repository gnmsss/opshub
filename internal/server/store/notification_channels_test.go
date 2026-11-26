package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func notificationFixture(t *testing.T) (*Store, *User, string, NotificationChannel) {
	t.Helper()
	s := open(t)
	u, e := s.CreateUser(context.Background(), "admin", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.CreateSession(context.Background(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	return s, u, token, NotificationChannel{ID: RandomToken(8), Name: "通知草稿", Provider: "smtp", SchemaVersion: 1, EncryptedConfig: "encrypted-canary"}
}
func TestNotificationChannelLifecycle(t *testing.T) {
	s, u, token, c := notificationFixture(t)
	ctx := context.Background()
	for _, provider := range []string{"smtp", "aliyun_sms", "tencent_sms", "wecom", "feishu", "dingtalk", "telegram"} {
		c.ID = RandomToken(8)
		c.Provider = provider
		r, e := s.CreateNotificationChannel(ctx, u.ID, token, c)
		if e != nil {
			t.Fatal(e)
		}
		if r.Revision != 1 || r.Enabled || r.SchemaVersion != 1 || r.CreatedAt == 0 {
			t.Fatal(r)
		}
		got, e := s.GetNotificationChannel(ctx, c.ID)
		if e != nil || got.EncryptedConfig != c.EncryptedConfig {
			t.Fatal(got, e)
		}
		b, e := json.Marshal(got)
		if e != nil || strings.Contains(string(b), "encrypted") || strings.Contains(string(b), "canary") {
			t.Fatal(string(b), e)
		}
		c.Name = "renamed"
		c.EncryptedConfig = "new-cipher"
		r, e = s.UpdateNotificationChannel(ctx, u.ID, token, 1, c)
		if e != nil || r.Revision != 2 {
			t.Fatal(r, e)
		}
		if _, e = s.UpdateNotificationChannel(ctx, u.ID, token, 1, c); !errors.Is(e, ErrNotificationConflict) {
			t.Fatal(e)
		}
		if e = s.DeleteNotificationChannel(ctx, c.ID, 1, u.ID, token); !errors.Is(e, ErrNotificationConflict) {
			t.Fatal(e)
		}
		if e = s.DeleteNotificationChannel(ctx, c.ID, 2, u.ID, token); e != nil {
			t.Fatal(e)
		}
		if _, e = s.GetNotificationChannel(ctx, c.ID); !errors.Is(e, ErrNotFound) {
			t.Fatal(e)
		}
	}
	list, e := s.ListNotificationChannels(ctx)
	if e != nil || list == nil || len(list) != 0 {
		t.Fatal(list, e)
	}
}
func TestNotificationChannelValidationAndSession(t *testing.T) {
	s, u, token, c := notificationFixture(t)
	ctx := context.Background()
	for _, mutate := range []func(*NotificationChannel){
		func(c *NotificationChannel) { c.Enabled = true }, func(c *NotificationChannel) { c.SchemaVersion = 2 },
		func(c *NotificationChannel) { c.Provider = "webhook" }, func(c *NotificationChannel) { c.EncryptedConfig = "" }, func(c *NotificationChannel) { c.EncryptedConfig = strings.Repeat("x", 22001) },
		func(c *NotificationChannel) { c.Name = strings.Repeat("中", 22) }, func(c *NotificationChannel) { c.Name = " name" }, func(c *NotificationChannel) { c.Name = "a\nb" },
		func(c *NotificationChannel) { c.ID = "bad" }, func(c *NotificationChannel) { c.Revision = 1 },
	} {
		bad := c
		mutate(&bad)
		if _, e := s.CreateNotificationChannel(ctx, u.ID, token, bad); !errors.Is(e, ErrInvalidNotificationChannel) {
			t.Fatal(e)
		}
	}
	if _, e := s.CreateNotificationChannel(ctx, u.ID+1, token, c); !errors.Is(e, ErrNotificationForbidden) {
		t.Fatal(e)
	}
	expired, e := s.CreateSession(ctx, u.ID, -time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateNotificationChannel(ctx, u.ID, expired, c); !errors.Is(e, ErrNotificationForbidden) {
		t.Fatal(e)
	}
	if _, e = s.CreateNotificationChannel(ctx, u.ID, token, c); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		"UPDATE notification_channels SET enabled=1,revision=2",
		"UPDATE notification_channels SET schema_version=2,revision=2",
		"UPDATE notification_channels SET provider='telegram',revision=2",
	} {
		if _, e = s.db.Exec(q); e == nil {
			t.Fatal("schema bypass", q)
		}
	}
	changed := c
	changed.Provider = "telegram"
	if _, e = s.UpdateNotificationChannel(ctx, u.ID, token, 1, changed); !errors.Is(e, ErrNotificationConflict) {
		t.Fatal(e)
	}
	if e = s.DeleteSession(ctx, token); e != nil {
		t.Fatal(e)
	}
	if _, e = s.UpdateNotificationChannel(ctx, u.ID, token, 1, c); !errors.Is(e, ErrNotificationForbidden) {
		t.Fatal(e)
	}
	if e = s.DeleteNotificationChannel(ctx, c.ID, 1, u.ID, token); !errors.Is(e, ErrNotificationForbidden) {
		t.Fatal(e)
	}
	c.ID = RandomToken(8)
	if _, e = s.CreateNotificationChannel(ctx, u.ID, token, c); !errors.Is(e, ErrNotificationForbidden) {
		t.Fatal(e)
	}
}
func TestNotificationChannelRollbackCASAndCapacity(t *testing.T) {
	s, u, token, c := notificationFixture(t)
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, e := s.db.Exec(q); e != nil {
			t.Fatal(e)
		}
	}
	exec("CREATE TRIGGER fail_notification BEFORE INSERT ON notification_channels BEGIN SELECT RAISE(ABORT,'synthetic');END")
	if _, e := s.CreateNotificationChannel(ctx, u.ID, token, c); e == nil {
		t.Fatal("insert failure hidden")
	}
	exec("DROP TRIGGER fail_notification")
	if _, e := s.GetNotificationChannel(ctx, c.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	if _, e := s.CreateNotificationChannel(ctx, u.ID, token, c); e != nil {
		t.Fatal(e)
	}
	exec("CREATE TRIGGER fail_notification BEFORE UPDATE ON notification_channels BEGIN SELECT RAISE(ABORT,'synthetic');END")
	bad := c
	bad.EncryptedConfig = "replacement"
	if _, e := s.UpdateNotificationChannel(ctx, u.ID, token, 1, bad); e == nil {
		t.Fatal("update failure hidden")
	}
	exec("DROP TRIGGER fail_notification")
	got, e := s.GetNotificationChannel(ctx, c.ID)
	if e != nil || got.Revision != 1 || got.EncryptedConfig != c.EncryptedConfig {
		t.Fatal(got, e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := s.UpdateNotificationChannel(ctx, u.ID, token, 1, c); results <- e }()
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		} else if !errors.Is(e, ErrNotificationConflict) {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal(success)
	}
	exec("CREATE TRIGGER fail_notification BEFORE DELETE ON notification_channels BEGIN SELECT RAISE(ABORT,'synthetic');END")
	if e = s.DeleteNotificationChannel(ctx, c.ID, 2, u.ID, token); e == nil {
		t.Fatal("delete failure hidden")
	}
	exec("DROP TRIGGER fail_notification")
	if _, e = s.GetNotificationChannel(ctx, c.ID); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 99; i++ {
		c.ID = fmt.Sprintf("%016x", i)
		if _, e = s.CreateNotificationChannel(ctx, u.ID, token, c); e != nil {
			t.Fatal(i, e)
		}
	}
	c.ID = "ffffffffffffffff"
	if _, e = s.CreateNotificationChannel(ctx, u.ID, token, c); !errors.Is(e, ErrNotificationConflict) {
		t.Fatal(e)
	}
	list, e := s.ListNotificationChannels(ctx)
	if e != nil || len(list) != 100 {
		t.Fatal(len(list), e)
	}
	if e = s.DeleteNotificationChannel(ctx, list[0].ID, list[0].Revision, u.ID, token); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateNotificationChannel(ctx, u.ID, token, c); e != nil {
		t.Fatal(e)
	}
}
func TestNotificationMigrationPreservesSSHAndAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == notificationChannelsMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?);
 INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES('0123456789abcdef','old ssh','',123,'ssh');
 INSERT INTO ssh_connections VALUES('0123456789abcdef',7,'192.0.2.1',22,'root','password','synthetic-pin','frozen-cipher',123,456);
 INSERT INTO audit_entries(created_at,actor_id,username,action,target,http_status,outcome,finished_at) VALUES(123,1,'admin','ssh.update','0123456789abcdef',200,'response_recorded',456)`, at); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	c, e := s.GetSSHConnection(context.Background(), "0123456789abcdef")
	if e != nil || c.Revision != 7 || c.EncryptedCredential != "frozen-cipher" || c.CreatedAt != 123 || c.UpdatedAt != 456 {
		t.Fatal(c, e)
	}
	list, e := s.ListNotificationChannels(context.Background())
	if e != nil || len(list) != 0 {
		t.Fatal(list, e)
	}
	var target, outcome string
	if e = s.db.QueryRow("SELECT target,outcome FROM audit_entries").Scan(&target, &outcome); e != nil || target != c.ServerID || outcome != "response_recorded" {
		t.Fatal(target, outcome, e)
	}
}
