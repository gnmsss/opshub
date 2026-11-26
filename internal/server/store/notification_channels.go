package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	platformdb "opshub/internal/platform/db"
)

var notificationChannelID = regexp.MustCompile(`^[0-9a-f]{16}$`)

var ErrNotificationConflict = errors.New("notification configuration changed or capacity reached")
var ErrNotificationForbidden = errors.New("notification session authorization failed")
var ErrInvalidNotificationChannel = errors.New("invalid notification channel")
var ErrNotificationInvalid = ErrInvalidNotificationChannel

const notificationChannelsMigration = `
CREATE TABLE notification_channels(
 id TEXT PRIMARY KEY CHECK(length(id)=16 AND ltrim(id,'0123456789abcdef')=''),
 name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 64),
 provider TEXT NOT NULL CHECK(provider IN('smtp','aliyun_sms','tencent_sms','wecom','feishu','dingtalk','telegram')),
 schema_version INTEGER NOT NULL CHECK(schema_version=1),
 revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled=0),
 encrypted_config TEXT NOT NULL CHECK(length(CAST(encrypted_config AS BLOB)) BETWEEN 1 AND 22000),
 created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL
);
CREATE TRIGGER notification_channel_capacity BEFORE INSERT ON notification_channels WHEN (SELECT count(*) FROM notification_channels)>=100 BEGIN SELECT RAISE(ABORT,'notification capacity reached');END;
CREATE TRIGGER notification_channel_revision BEFORE UPDATE ON notification_channels WHEN NEW.id<>OLD.id OR NEW.provider<>OLD.provider OR NEW.schema_version<>OLD.schema_version OR NEW.created_at<>OLD.created_at OR NEW.revision<>OLD.revision+1 BEGIN SELECT RAISE(ABORT,'notification identity or revision invalid');END;
`

type NotificationChannel struct {
	ID              string `json:"id"`
	OrgID           string `json:"org_id,omitempty"`
	Name            string `json:"name"`
	Provider        string `json:"provider"`
	SchemaVersion   int    `json:"schema_version"`
	Revision        int64  `json:"revision"`
	Enabled         bool   `json:"enabled"`
	EncryptedConfig string `json:"-"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
	LastTestAt      int64  `json:"last_test_at,omitempty"`
	LastTestStatus  string `json:"last_test_status,omitempty"`
	LastTestError   string `json:"last_test_error,omitempty"`
}

func validNotificationChannel(c NotificationChannel) bool {
	if !notificationChannelID.MatchString(c.ID) || !utf8.ValidString(c.Name) || strings.TrimSpace(c.Name) != c.Name || len(c.Name) < 1 || len(c.Name) > 64 || c.SchemaVersion != 1 || c.Enabled || len(c.EncryptedConfig) < 1 || len(c.EncryptedConfig) > 22000 || c.Revision != 0 || c.CreatedAt != 0 || c.UpdatedAt != 0 {
		return false
	}
	for _, r := range c.Name {
		if unicode.IsControl(r) {
			return false
		}
	}
	switch c.Provider {
	case "smtp", "aliyun_sms", "tencent_sms", "wecom", "feishu", "dingtalk", "telegram":
		return true
	}
	return false
}

const notificationChannelLegacyCols = "id,name,provider,schema_version,revision,enabled,encrypted_config,created_at,updated_at"
const notificationChannelCols = "id,org_id,name,provider,schema_version,revision,enabled,encrypted_config,created_at,updated_at"

func scanNotificationChannelLegacy(row interface{ Scan(...any) error }) (*NotificationChannel, error) {
	r := new(NotificationChannel)
	var enabled int
	e := row.Scan(&r.ID, &r.Name, &r.Provider, &r.SchemaVersion, &r.Revision, &enabled, &r.EncryptedConfig, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	r.OrgID = "default"
	r.Enabled = enabled != 0
	return r, e
}

func scanNotificationChannel(row interface{ Scan(...any) error }) (*NotificationChannel, error) {
	r := new(NotificationChannel)
	var enabled int
	e := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.Provider, &r.SchemaVersion, &r.Revision, &enabled, &r.EncryptedConfig, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if r.OrgID == "" {
		r.OrgID = "default"
	}
	r.Enabled = enabled != 0
	return r, e
}
const notificationChannelColsWithStatus = "c.id,c.org_id,c.name,c.provider,c.schema_version,c.revision,c.enabled,c.encrypted_config,c.created_at,c.updated_at,COALESCE(t.last_test_at,0),COALESCE(t.last_test_status,''),COALESCE(t.last_test_error,'')"

func scanNotificationChannelWithStatus(row interface{ Scan(...any) error }) (*NotificationChannel, error) {
	r := new(NotificationChannel)
	var enabled int
	e := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.Provider, &r.SchemaVersion, &r.Revision, &enabled, &r.EncryptedConfig, &r.CreatedAt, &r.UpdatedAt, &r.LastTestAt, &r.LastTestStatus, &r.LastTestError)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if r.OrgID == "" {
		r.OrgID = "default"
	}
	r.Enabled = enabled != 0
	return r, e
}
func (s *Store) GetNotificationChannel(ctx context.Context, id string) (*NotificationChannel, error) {
	if !s.wave1aReady {
		return scanNotificationChannelLegacy(s.db.QueryRowContext(ctx, "SELECT "+notificationChannelLegacyCols+" FROM notification_channels WHERE id=?", id))
	}
	return scanNotificationChannelWithStatus(s.db.QueryRowContext(ctx, "SELECT "+notificationChannelColsWithStatus+" FROM notification_channels c LEFT JOIN notification_channel_test_status t ON t.channel_id = c.id WHERE c.id=?", id))
}
func (s *Store) ListNotificationChannels(ctx context.Context) ([]NotificationChannel, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT "+notificationChannelColsWithStatus+" FROM notification_channels c LEFT JOIN notification_channel_test_status t ON t.channel_id = c.id ORDER BY c.created_at,c.id LIMIT 101")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []NotificationChannel{}
	for rows.Next() {
		r, e := scanNotificationChannelWithStatus(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, *r)
		if len(out) > 100 {
			return nil, ErrNotificationConflict
		}
	}
	return out, rows.Err()
}
func (s *Store) ListNotificationChannelsByOrg(ctx context.Context, orgID string) ([]NotificationChannel, error) {
	if orgID == "" {
		orgID = "default"
	}
	rows, e := s.db.QueryContext(ctx, "SELECT "+notificationChannelColsWithStatus+" FROM notification_channels c LEFT JOIN notification_channel_test_status t ON t.channel_id = c.id WHERE c.org_id = ? ORDER BY c.created_at,c.id LIMIT 101", orgID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []NotificationChannel{}
	for rows.Next() {
		r, e := scanNotificationChannelWithStatus(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, *r)
		if len(out) > 100 {
			return nil, ErrNotificationConflict
		}
	}
	return out, rows.Err()
}
func notificationAuthorize(ctx context.Context, tx *platformdb.Tx, actor int64, token string) error {
	if _, e := tx.ExecContext(ctx, "UPDATE notification_channels SET revision=revision WHERE 1 = 0"); e != nil {
		return e
	}
	e := sshAuthorize(ctx, tx, actor, token)
	if errors.Is(e, ErrSSHForbidden) {
		return ErrNotificationForbidden
	}
	return e
}
func notificationExactlyOne(r sql.Result, e error) error {
	if e != nil {
		return e
	}
	n, e := r.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrNotificationConflict
	}
	return nil
}
func (s *Store) CreateNotificationChannel(ctx context.Context, actor int64, token string, c NotificationChannel) (*NotificationChannel, error) {
	if !validNotificationChannel(c) {
		return nil, ErrInvalidNotificationChannel
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = notificationAuthorize(ctx, tx, actor, token); e != nil {
		return nil, e
	}
	var total, duplicate int
	if e = tx.QueryRowContext(ctx, "SELECT count(*), COALESCE(SUM(CASE WHEN id = ? THEN 1 ELSE 0 END), 0) FROM notification_channels", c.ID).Scan(&total, &duplicate); e != nil {
		return nil, e
	}
	if total >= 100 || duplicate != 0 {
		return nil, ErrNotificationConflict
	}
	if c.OrgID == "" {
		c.OrgID = "default"
	}
	c.Revision = 1
	c.CreatedAt = time.Now().Unix()
	c.UpdatedAt = c.CreatedAt
	if !s.wave1aReady {
		if e = notificationExactlyOne(tx.ExecContext(ctx, "INSERT INTO notification_channels("+notificationChannelLegacyCols+") VALUES(?,?,?,?,?,?,?,?,?)", c.ID, c.Name, c.Provider, c.SchemaVersion, c.Revision, 0, c.EncryptedConfig, c.CreatedAt, c.UpdatedAt)); e != nil {
			return nil, e
		}
	} else {
		if e = notificationExactlyOne(tx.ExecContext(ctx, "INSERT INTO notification_channels("+notificationChannelCols+") VALUES(?,?,?,?,?,?,?,?,?,?)", c.ID, c.OrgID, c.Name, c.Provider, c.SchemaVersion, c.Revision, 0, c.EncryptedConfig, c.CreatedAt, c.UpdatedAt)); e != nil {
			return nil, e
		}
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &c, nil
}
func (s *Store) UpdateNotificationChannel(ctx context.Context, actor int64, token string, expectedRevision int64, c NotificationChannel) (*NotificationChannel, error) {
	if !validNotificationChannel(c) || expectedRevision < 1 {
		return nil, ErrInvalidNotificationChannel
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = notificationAuthorize(ctx, tx, actor, token); e != nil {
		return nil, e
	}
	var old *NotificationChannel
	if !s.wave1aReady {
		old, e = scanNotificationChannelLegacy(tx.QueryRowContext(ctx, "SELECT "+notificationChannelLegacyCols+" FROM notification_channels WHERE id=?", c.ID))
	} else {
		old, e = scanNotificationChannel(tx.QueryRowContext(ctx, "SELECT "+notificationChannelCols+" FROM notification_channels WHERE id=?", c.ID))
	}
	if e != nil {
		return nil, e
	}
	if old.Revision != expectedRevision || old.Revision >= 9007199254740991 || old.Provider != c.Provider || old.SchemaVersion != c.SchemaVersion {
		return nil, ErrNotificationConflict
	}
	c.Revision = old.Revision + 1
	c.CreatedAt = old.CreatedAt
	c.UpdatedAt = time.Now().Unix()
	if e = notificationExactlyOne(tx.ExecContext(ctx, "UPDATE notification_channels SET name=?,revision=?,encrypted_config=?,updated_at=? WHERE id=? AND revision=?", c.Name, c.Revision, c.EncryptedConfig, c.UpdatedAt, c.ID, expectedRevision)); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &c, nil
}
func (s *Store) DeleteNotificationChannel(ctx context.Context, id string, expectedRevision, actor int64, token string) error {
	if !notificationChannelID.MatchString(id) || expectedRevision < 1 {
		return ErrInvalidNotificationChannel
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = notificationAuthorize(ctx, tx, actor, token); e != nil {
		return e
	}
	var rev int64
	e = tx.QueryRowContext(ctx, "SELECT revision FROM notification_channels WHERE id=?", id).Scan(&rev)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNotFound
	}
	if e != nil {
		return e
	}
	if rev != expectedRevision {
		return ErrNotificationConflict
	}
	if e = notificationExactlyOne(tx.ExecContext(ctx, "DELETE FROM notification_channels WHERE id=? AND revision=?", id, expectedRevision)); e != nil {
		return e
	}
	return tx.Commit()
}
