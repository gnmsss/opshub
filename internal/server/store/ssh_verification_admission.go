package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"time"

	"opshub/internal/server/sshconfig"
)

const sshVerificationEligibilityMigration = `CREATE TABLE ssh_verification_eligibility_records (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 actor_id INTEGER NOT NULL CHECK(actor_id>0),
 target_id TEXT NOT NULL,
 connection_revision INTEGER NOT NULL CHECK(connection_revision>0),
 scope_digest TEXT NOT NULL CHECK(length(scope_digest)=64),
 target_digest TEXT NOT NULL CHECK(length(target_digest)=64),
 checked_at INTEGER NOT NULL CHECK(checked_at>0),
 result TEXT NOT NULL CHECK(result='eligibility_checked_no_dispatch')
);
CREATE TRIGGER ssh_eligibility_immutable_update BEFORE UPDATE ON ssh_verification_eligibility_records BEGIN SELECT RAISE(ABORT,'eligibility records immutable');END;

`
const SSHVerificationEligibilityResult = "eligibility_checked_no_dispatch"

var ErrSSHAdmissionDenied = errors.New("SSH verification eligibility denied")
var ErrSSHAdmissionUnavailable = errors.New("SSH verification eligibility unavailable")

// SSHVerificationScope is supplied by trusted deployment code, never by an
// HTTP request or a saved connection. It is not a global administrator role.
type SSHVerificationScope struct {
	actorID    int64
	version    string
	target     sshconfig.TargetSnapshot
	candidates []netip.Addr
	policy     *sshconfig.DestinationPolicy
	digest     string
}

func NewSSHVerificationScope(actorID int64, version string, approved sshconfig.ApprovedTarget, candidates []netip.Addr) (*SSHVerificationScope, error) {
	if actorID <= 0 {
		return nil, ErrSSHAdmissionDenied
	}
	p, c := sshconfig.NewDestinationPolicy(version, []sshconfig.ApprovedTarget{approved})
	if c != sshconfig.PolicyReady {
		return nil, ErrSSHAdmissionDenied
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, c = p.Prepare(ctx, approved.Target, candidates); c != sshconfig.PolicyReady {
		return nil, ErrSSHAdmissionDenied
	}
	allowed := append([]netip.Addr(nil), approved.AllowedIPs...)
	cand := append([]netip.Addr(nil), candidates...)
	sort.Slice(allowed, func(i, j int) bool { return allowed[i].Less(allowed[j]) })
	sort.Slice(cand, func(i, j int) bool { return cand[i].Less(cand[j]) })
	digest := sshEligibilityDigest(struct {
		Purpose             string
		Actor               int64
		Version             string
		Target              sshconfig.TargetSnapshot
		Allowed, Candidates []netip.Addr
	}{"opshub.ssh.eligibility.scope.v1", actorID, version, approved.Target, allowed, cand})
	return &SSHVerificationScope{actorID, version, approved.Target, cand, p, digest}, nil
}

// SSHVerificationEligibility is a historical point-in-time receipt, NOT a
// lease, a reusable authorization, or proof of a connection. Future network
// work requires fresh authorization and a separate durable terminal workflow.
type SSHVerificationEligibility struct {
	RecordID           int64  `json:"record_id"`
	ServerID           string `json:"server_id"`
	ConnectionRevision int64  `json:"connection_revision"`
	ScopeDigest        string `json:"scope_digest"`
	TargetDigest       string `json:"target_digest"`
	CheckedAt          int64  `json:"checked_at"`
	Result             string `json:"result"`
}

// AdmitSSHVerification never loads encrypted credentials, resolves DNS, or
// calls a transport. A successful commit records a terminal no-dispatch result.
func (s *Store) AdmitSSHVerification(ctx context.Context, scope *SSHVerificationScope, sessionToken, serverID string, expectedRevision int64) (*SSHVerificationEligibility, error) {
	if ctx == nil || scope == nil || sessionToken == "" || len(sessionToken) > 1024 || serverID != scope.target.ServerID || expectedRevision != scope.target.ConnectionRevision {
		return nil, ErrSSHAdmissionDenied
	}
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return nil, ErrSSHAdmissionDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, ErrSSHAdmissionUnavailable
	}
	defer tx.Rollback()
	if e = sshWriter(ctx, tx); e != nil {
		return nil, ErrSSHAdmissionUnavailable
	}
	checkedAt := time.Now().Unix() // Start of checks, not commit-time validity.
	if e = sshAuthorize(ctx, tx, scope.actorID, sessionToken); e != nil {
		if errors.Is(e, ErrSSHForbidden) {
			return nil, ErrSSHAdmissionDenied
		}
		return nil, ErrSSHAdmissionUnavailable
	}
	var t sshconfig.TargetSnapshot
	e = tx.QueryRowContext(ctx, `SELECT c.server_id,c.revision,c.host,c.port,c.host_public_key FROM ssh_connections c JOIN servers s ON s.id=c.server_id WHERE c.server_id=? AND s.mode='ssh'`, serverID).Scan(&t.ServerID, &t.ConnectionRevision, &t.Host, &t.Port, &t.HostPublicKey)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrSSHAdmissionDenied
	}
	if e != nil {
		return nil, ErrSSHAdmissionUnavailable
	}
	if t != scope.target {
		return nil, ErrSSHAdmissionDenied
	}
	if _, c := scope.policy.Prepare(ctx, t, scope.candidates); c != sshconfig.PolicyReady {
		return nil, ErrSSHAdmissionDenied
	}
	targetDigest := sshEligibilityDigest(struct {
		Purpose string
		Target  sshconfig.TargetSnapshot
	}{"opshub.ssh.eligibility.target.v1", t})
	id, e := tx.InsertReturningID(ctx, `INSERT INTO ssh_verification_eligibility_records(actor_id,target_id,connection_revision,scope_digest,target_digest,checked_at,result) VALUES(?,?,?,?,?,?,?)`, "id", scope.actorID, t.ServerID, t.ConnectionRevision, scope.digest, targetDigest, checkedAt, SSHVerificationEligibilityResult)
	if e != nil || id <= 0 {
		return nil, ErrSSHAdmissionUnavailable
	}
	if ctx.Err() != nil {
		return nil, ErrSSHAdmissionDenied
	}
	if e = tx.Commit(); e != nil {
		return nil, ErrSSHAdmissionUnavailable
	}
	return &SSHVerificationEligibility{id, t.ServerID, t.ConnectionRevision, scope.digest, targetDigest, checkedAt, SSHVerificationEligibilityResult}, nil
}

func sshEligibilityDigest(v any) string {
	b, _ := json.Marshal(v) // Only fixed, JSON-encodable internal structs are supplied.
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
