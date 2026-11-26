package store

import (
	"context"
	"database/sql"
	"errors"
	"golang.org/x/crypto/ssh"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	platformdb "opshub/internal/platform/db"
)

var ErrSSHConflict = errors.New("SSH configuration changed or requires dedicated operation")
var ErrSSHForbidden = errors.New("SSH session authorization failed")
var ErrInvalidSSHConnection = errors.New("invalid SSH connection")

const sshConnectionsMigration = `ALTER TABLE servers ADD COLUMN mode TEXT NOT NULL DEFAULT 'agent' CHECK(mode IN('agent','ssh'));
CREATE TABLE ssh_connections(server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,revision INTEGER NOT NULL CHECK(revision>0),host TEXT NOT NULL,port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),username TEXT NOT NULL,auth_type TEXT NOT NULL CHECK(auth_type IN('password','private_key')),host_public_key TEXT NOT NULL,encrypted_credential TEXT NOT NULL CHECK(length(encrypted_credential)>0),created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL);
CREATE TRIGGER server_mode_immutable BEFORE UPDATE OF mode ON servers WHEN NEW.mode<>OLD.mode BEGIN SELECT RAISE(ABORT,'server mode immutable');END;
CREATE TRIGGER ssh_server_no_agent_secret_insert BEFORE INSERT ON servers WHEN NEW.mode='ssh' AND NEW.secret_hash<>'' BEGIN SELECT RAISE(ABORT,'SSH cannot have agent secret');END;
CREATE TRIGGER ssh_server_no_agent_secret_update BEFORE UPDATE OF secret_hash ON servers WHEN NEW.mode='ssh' AND NEW.secret_hash<>'' BEGIN SELECT RAISE(ABORT,'SSH cannot have agent secret');END;
CREATE TRIGGER ssh_connection_mode BEFORE INSERT ON ssh_connections WHEN NOT EXISTS(SELECT 1 FROM servers WHERE id=NEW.server_id AND mode='ssh') BEGIN SELECT RAISE(ABORT,'SSH server required');END;
CREATE TRIGGER ssh_connection_revision BEFORE UPDATE ON ssh_connections WHEN NEW.server_id<>OLD.server_id OR NEW.created_at<>OLD.created_at OR NEW.revision<>OLD.revision+1 BEGIN SELECT RAISE(ABORT,'SSH revision invalid');END;
`

type SSHConnection struct {
	ServerID            string `json:"server_id"`
	OrgID               string `json:"org_id,omitempty"`
	Name                string `json:"name"`
	Revision            int64  `json:"revision"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Username            string `json:"username"`
	AuthType            string `json:"auth_type"`
	HostPublicKey       string `json:"host_public_key"`
	EncryptedCredential string `json:"-"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

var sshServerID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var sshUsername = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)
var sshDNSLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validSSHConnection(c SSHConnection) bool {
	if !sshServerID.MatchString(c.ServerID) || !utf8.ValidString(c.Name) || strings.TrimSpace(c.Name) != c.Name || len(c.Name) < 1 || len(c.Name) > 64 || !sshUsername.MatchString(c.Username) || c.Port < 1 || c.Port > 65535 || (c.AuthType != "password" && c.AuthType != "private_key") || len(c.EncryptedCredential) < 1 || len(c.EncryptedCredential) > 65536 || len(c.HostPublicKey) < 1 || len(c.HostPublicKey) > 16384 || len(c.Host) > 253 {
		return false
	}
	for _, r := range c.Name {
		if unicode.IsControl(r) {
			return false
		}
	}
	if net.ParseIP(c.Host) == nil {
		if len(c.Host) < 1 || len(c.Host) > 253 {
			return false
		}
		for _, label := range strings.Split(c.Host, ".") {
			if !sshDNSLabel.MatchString(label) {
				return false
			}
		}
	}
	pin := strings.TrimSpace(c.HostPublicKey)
	key, comment, options, rest, e := ssh.ParseAuthorizedKey([]byte(pin))
	return e == nil && key != nil && key.Type() == ssh.KeyAlgoED25519 && comment == "" && len(options) == 0 && len(strings.TrimSpace(string(rest))) == 0 && !strings.ContainsAny(pin, "\r\n")
}
func sshWriter(ctx context.Context, tx *platformdb.Tx) error {
	_, e := tx.ExecContext(ctx, `UPDATE ssh_connections SET revision=revision WHERE 1 = 0`)
	return e
}
func sshAuthorize(ctx context.Context, tx *platformdb.Tx, userID int64, token string) error {
	if userID < 1 || token == "" {
		return ErrSSHForbidden
	}
	var found int64
	e := tx.QueryRowContext(ctx, `SELECT u.id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.user_id=? AND s.expires_at>?`, HashToken(token), userID, time.Now().Unix()).Scan(&found)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrSSHForbidden
	}
	return e
}

const sshConnectionCols = `c.server_id,s.org_id,s.name,c.revision,c.host,c.port,c.username,c.auth_type,c.host_public_key,c.encrypted_credential,c.created_at,c.updated_at`

func scanSSHConnection(row interface{ Scan(...any) error }) (*SSHConnection, error) {
	r := new(SSHConnection)
	e := row.Scan(&r.ServerID, &r.OrgID, &r.Name, &r.Revision, &r.Host, &r.Port, &r.Username, &r.AuthType, &r.HostPublicKey, &r.EncryptedCredential, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if e == nil && r.OrgID == "" {
		r.OrgID = "default"
	}
	return r, e
}
func (s *Store) GetSSHConnection(ctx context.Context, id string) (*SSHConnection, error) {
	return scanSSHConnection(s.db.QueryRowContext(ctx, `SELECT `+sshConnectionCols+` FROM ssh_connections c JOIN servers s ON s.id=c.server_id WHERE c.server_id=? AND s.mode='ssh'`, id))
}
func (s *Store) ListSSHConnections(ctx context.Context) ([]SSHConnection, error) {
	rows, e := s.db.QueryContext(ctx, `SELECT `+sshConnectionCols+` FROM ssh_connections c JOIN servers s ON s.id=c.server_id WHERE s.mode='ssh' ORDER BY c.created_at,c.server_id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []SSHConnection{}
	for rows.Next() {
		r, e := scanSSHConnection(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}
func (s *Store) CreateSSHServer(ctx context.Context, actorID int64, sessionToken string, c SSHConnection) (*SSHConnection, error) {
	return s.CreateSSHServerWithGuard(ctx, actorID, sessionToken, c, nil)
}

// CreateSSHServerWithGuard serializes SSH server creation with agent
// registrations via s.serverAddMu and evaluates the in-transaction server count
// against prepareGuard before inserting into servers.
func (s *Store) CreateSSHServerWithGuard(ctx context.Context, actorID int64, sessionToken string, c SSHConnection, prepareGuard func(context.Context) (func(used int) error, error)) (*SSHConnection, error) {
	if !validSSHConnection(c) || c.Revision != 0 || c.CreatedAt != 0 || c.UpdatedAt != 0 {
		return nil, ErrInvalidSSHConnection
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	s.serverAddMu.Lock()
	defer s.serverAddMu.Unlock()

	var checkUsage func(used int) error
	if prepareGuard != nil {
		var err error
		checkUsage, err = prepareGuard(ctx)
		if err != nil {
			return nil, err
		}
	}

	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = tx.AdvisoryXactLock(ctx, pgServerQuotaLockKey); e != nil {
		return nil, e
	}
	if e = sshWriter(ctx, tx); e != nil {
		return nil, e
	}
	if e = sshAuthorize(ctx, tx, actorID, sessionToken); e != nil {
		return nil, e
	}
	var exists int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM servers WHERE id=?`, c.ServerID).Scan(&exists); e != nil {
		return nil, e
	}
	if exists != 0 {
		return nil, ErrSSHConflict
	}
	if checkUsage != nil {
		var used int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM servers`).Scan(&used); e != nil {
			return nil, e
		}
		if e = checkUsage(used); e != nil {
			return nil, e
		}
	}
	if strings.TrimSpace(c.OrgID) == "" {
		c.OrgID = "default"
	}
	c.HostPublicKey = strings.TrimSpace(c.HostPublicKey)
	c.Revision = 1
	c.CreatedAt = time.Now().Unix()
	c.UpdatedAt = c.CreatedAt
	if e = sshExactlyOne(tx.ExecContext(ctx, `INSERT INTO servers(id,org_id,name,secret_hash,created_at,mode) VALUES(?,?,?,'',?,'ssh')`, c.ServerID, c.OrgID, c.Name, c.CreatedAt)); e != nil {
		return nil, e
	}
	if e = sshExactlyOne(tx.ExecContext(ctx, `INSERT INTO ssh_connections(server_id,org_id,revision,host,port,username,auth_type,host_public_key,encrypted_credential,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, c.ServerID, c.OrgID, c.Revision, c.Host, c.Port, c.Username, c.AuthType, c.HostPublicKey, c.EncryptedCredential, c.CreatedAt, c.UpdatedAt)); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &c, nil
}
func (s *Store) UpdateSSHServer(ctx context.Context, actorID int64, sessionToken string, expectedRevision int64, c SSHConnection) (*SSHConnection, error) {
	if !validSSHConnection(c) || expectedRevision < 1 || c.Revision != 0 || c.CreatedAt != 0 || c.UpdatedAt != 0 {
		return nil, ErrInvalidSSHConnection
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = tx.AdvisoryXactLock(ctx, pgServerQuotaLockKey); e != nil {
		return nil, e
	}
	if e = sshWriter(ctx, tx); e != nil {
		return nil, e
	}
	if e = sshAuthorize(ctx, tx, actorID, sessionToken); e != nil {
		return nil, e
	}
	var rev int64
	e = tx.QueryRowContext(ctx, `SELECT c.revision,c.created_at FROM ssh_connections c JOIN servers s ON s.id=c.server_id WHERE c.server_id=? AND s.mode='ssh'`, c.ServerID).Scan(&rev, &c.CreatedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if e != nil {
		return nil, e
	}
	if rev != expectedRevision || rev >= 9007199254740991 {
		return nil, ErrSSHConflict
	}
	c.HostPublicKey = strings.TrimSpace(c.HostPublicKey)
	c.Revision = rev + 1
	c.UpdatedAt = time.Now().Unix()
	if e = sshExactlyOne(tx.ExecContext(ctx, `UPDATE ssh_connections SET revision=?,host=?,port=?,username=?,auth_type=?,host_public_key=?,encrypted_credential=?,updated_at=? WHERE server_id=? AND revision=?`, c.Revision, c.Host, c.Port, c.Username, c.AuthType, c.HostPublicKey, c.EncryptedCredential, c.UpdatedAt, c.ServerID, expectedRevision)); e != nil {
		return nil, e
	}
	if e = sshExactlyOne(tx.ExecContext(ctx, `UPDATE servers SET name=? WHERE id=? AND mode='ssh'`, c.Name, c.ServerID)); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &c, nil
}
func (s *Store) DeleteSSHServer(ctx context.Context, id string, expectedRevision, actorID int64, sessionToken string) error {
	if !sshServerID.MatchString(id) || expectedRevision < 1 {
		return ErrInvalidSSHConnection
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = sshWriter(ctx, tx); e != nil {
		return e
	}
	if e = sshAuthorize(ctx, tx, actorID, sessionToken); e != nil {
		return e
	}
	var rev int64
	e = tx.QueryRowContext(ctx, `SELECT c.revision FROM ssh_connections c JOIN servers s ON s.id=c.server_id WHERE c.server_id=? AND s.mode='ssh'`, id).Scan(&rev)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNotFound
	}
	if e != nil {
		return e
	}
	if rev != expectedRevision {
		return ErrSSHConflict
	}
	if e = sshExactlyOne(tx.ExecContext(ctx, `DELETE FROM servers WHERE id=? AND mode='ssh'`, id)); e != nil {
		return e
	}
	return tx.Commit()
}

func sshExactlyOne(result sql.Result, e error) error {
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrSSHConflict
	}
	return nil
}

// SSHLoopbackCheckAction is the sole audited trial authentication endpoint.
const SSHLoopbackCheckAction = "POST /api/ssh-servers/{id}/verify-loopback"

// ReadSSHLoopbackCheck reads exactly one current row only when its live session
// and the exact pending audit intent match in the same SQLite statement.
func (s *Store) ReadSSHLoopbackCheck(ctx context.Context, actorID int64, session, id string, revision, auditID int64) (*SSHConnection, error) {
	if actorID <= 0 || session == "" || !sshServerID.MatchString(id) || revision <= 0 || auditID <= 0 {
		return nil, ErrSSHForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return scanSSHConnection(s.db.QueryRowContext(ctx, `SELECT `+sshConnectionCols+`
	 FROM ssh_connections c JOIN servers s ON s.id=c.server_id
	 JOIN sessions x ON x.token_hash=? AND x.user_id=? AND x.expires_at>?
	 JOIN users u ON u.id=x.user_id
	 JOIN audit_entries a ON a.id=? AND a.actor_id=u.id AND a.target=c.server_id
	  AND a.action=? AND a.outcome='pending' AND a.http_status=0
	 WHERE c.server_id=? AND c.revision=? AND s.mode='ssh' AND c.host='127.0.0.1' AND c.auth_type='private_key'`,
		HashToken(session), actorID, time.Now().Unix(), auditID, SSHLoopbackCheckAction, id, revision))
}
