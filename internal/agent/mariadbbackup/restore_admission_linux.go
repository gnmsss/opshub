package mariadbbackup

import (
	"context"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

// Keep exact admitted handles together. Only the archive is immutable by seal;
// even these local checks do not authenticate a connected target or grant any
// permission to create a SQL process. There is no live executor.
type restoreInput struct {
	snapshot, client, ca *os.File
	policy               restoreProfile
	pinnedUntil          time.Time
	receipt              Receipt
	mu                   sync.Mutex
	attempted, closed    bool
}

func (s *restoreInput) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	_ = s.snapshot.Close()
	_ = s.client.Close()
	_ = s.ca.Close()
}

// probe runs solely on a strong held admission after durable installation-wide
// reservation. No live executor exists, and the public checker never claims a slot.
func (s *restoreInput) probe(ctx context.Context, expected restoreClaimIdentity, run restoreProbeRunner) restoreAttemptOutcome {
	if s == nil || ctx.Err() != nil || os.Geteuid() == 0 {
		return restoreNotStarted
	}
	dir, _ := openProtected(restoreClaimDir, true, uint32(os.Geteuid()))
	if dir == nil {
		return restoreDispatchProtected
	}
	defer dir.Close()
	return s.probeAt(ctx, int(dir.Fd()), expected, run)
}

func (s *restoreInput) probeAt(ctx context.Context, dir int, expected restoreClaimIdentity, run restoreProbeRunner) restoreAttemptOutcome {
	if s == nil {
		return restoreNotStarted
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attempted {
		return restoreAttemptAlreadyClaimed
	}
	if s.closed || s.policy.version != 2 || s.snapshot == nil || s.client == nil || s.ca == nil ||
		ctx.Err() != nil || run == nil || !time.Now().Before(s.pinnedUntil) ||
		s.receipt.Status != LocalPublished || s.receipt.Version != pinnedReceiptVersion || s.receipt.Scope != s.policy.sourceScope ||
		s.receipt.Bytes < 1 || s.receipt.Bytes > maxArchiveBytes || !strongRestoreSnapshotValid(s.snapshot, s.receipt.Bytes) {
		return restoreNotStarted
	}
	s.attempted = true
	// Once reservation was attempted, errors may mean a marker already
	// exists. None can be converted into dispatch permission or a retry.
	if !s.claimDispatchAt(ctx, dir, expected) {
		return restoreDispatchProtected
	}
	result := probeRestoreBoundary(ctx, s.snapshot, s.receipt.Bytes, s.pinnedUntil, run)
	if result == restoreNotStarted {
		return restoreDispatchProtected
	}
	return result
}

func readRestoreProfile(name string) (restoreProfile, bool) {
	f, st := openProtected(name, false, 0)
	if f == nil {
		return restoreProfile{}, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxProfileBytes+1))
	if err != nil || int64(len(raw)) != st.Size || !stillSame(f, st) {
		return restoreProfile{}, false
	}
	return parseRestoreProfile(raw)
}

// CheckRestoreAdmission validates local files only. The result is not
// reusable permission to reopen the archive or connect to the target.
func CheckRestoreAdmission(ctx context.Context, profileName, receiptName, targetName string) RestoreAdmission {
	c, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	admitted, result := prepareRestoreAdmission(c, profileName, receiptName, targetName)
	if admitted != nil {
		admitted.close()
	}
	return result
}

func prepareRestoreAdmission(ctx context.Context, profileName, receiptName, targetName string) (*restoreInput, RestoreAdmission) {
	decline := func(status Status) (*restoreInput, RestoreAdmission) { return nil, RestoreAdmission{Status: status} }
	source, ok := readLocalConfiguration(profileName)
	if !ok || source.username == "" || source.tlsCA == "" || ctx.Err() != nil {
		return decline(ProfileRejected)
	}
	target, ok := readRestoreProfile(targetName)
	if !ok || !restorePolicyMatchesSource(target, source.profile) {
		return decline(RestorePolicyRejected)
	}
	root, _ := openProtected(source.archiveRoot, true, uint32(os.Geteuid()))
	if root == nil {
		return decline(RootRejected)
	}
	defer root.Close()
	scope := scopeForRoot(source.fingerprint, int(root.Fd()))
	if scope == "" || scope != target.sourceScope {
		return decline(RestoreSourceRejected)
	}
	r, ok := trustedReceipt(receiptName, scope, source.receiptVersion())
	if !ok {
		return decline(ReceiptRejected)
	}
	if !restoreClientQualified(target, runtime.GOOS, runtime.GOARCH) ||
		target.version == 2 && qualifyBackupProfile(source.profile, runtime.GOOS, runtime.GOARCH) != Ready {
		return decline(VendorUnqualified)
	}
	client := openLocalExecutable(target.binary, target.binaryHash)
	if client == nil {
		return decline(BinaryUnverified)
	}
	ca, targetCAIdentity := openDatabaseCA(target.tlsCA)
	if ca == nil {
		_ = client.Close()
		return decline(RestoreTLSRejected)
	}
	sourceCA, sourceCAIdentity := openDatabaseCA(source.tlsCA)
	if sourceCA != nil {
		_ = sourceCA.Close()
	}
	if sourceCA == nil || targetCAIdentity.der != target.caDERHash || targetCAIdentity.key == sourceCAIdentity.key {
		_ = ca.Close()
		_ = client.Close()
		return decline(RestoreTLSRejected)
	}
	status := RestoreInputVerified
	var sourceLeaf, targetLeaf sourceTLSIdentity
	sourceRootKey, targetRootKey := canonicalPublicKeyHash(sourceCAIdentity.cert), canonicalPublicKeyHash(targetCAIdentity.cert)
	if target.version == 2 {
		now := time.Now()
		var sourceOK, targetOK bool
		// The receipt matched the exact original source profile above; its DER
		// pin must match the protected leaf before we trust that leaf's public key.
		sourceLeaf, sourceOK = readProtectedLeaf(source.serverLeaf, sourceCAIdentity.cert, source.serverHash, now)
		targetLeaf, targetOK = readProtectedLeaf(target.serverLeaf, targetCAIdentity.cert, target.serverHash, now)
		if !sourceOK || !targetOK || !pinnedRestoreIdentitiesIndependent(sourceRootKey, targetRootKey, sourceLeaf, targetLeaf, now) {
			_ = ca.Close()
			_ = client.Close()
			return decline(RestoreTargetPinRejected)
		}
		status = RestorePinnedInputsVerified
	}
	snapshot := restoreSnapshotAt(ctx, int(root.Fd()), source, target, r)
	if snapshot == nil {
		_ = ca.Close()
		_ = client.Close()
		return decline(SnapshotRejected)
	}
	if status == RestorePinnedInputsVerified &&
		(!pinnedRestoreIdentitiesIndependent(sourceRootKey, targetRootKey, sourceLeaf, targetLeaf, time.Now()) || ctx.Err() != nil) {
		_ = snapshot.Close()
		_ = ca.Close()
		_ = client.Close()
		return decline(RestoreTargetPinRejected)
	}
	var until time.Time
	if status == RestorePinnedInputsVerified {
		until = earlierCertExpiry(sourceLeaf.until, targetLeaf.until)
	}
	return &restoreInput{snapshot: snapshot, client: client, ca: ca, policy: target, pinnedUntil: until, receipt: r},
		RestoreAdmission{Status: status, Archive: r.Archive, Bytes: r.Bytes, SourceFormat: sourceNamedV1}
}

// Only a receipt previously admitted from the protected path is passed here
// in production. Verify the exact pairing again at the sealed-byte boundary.
func restoreSnapshotAt(ctx context.Context, parent int, source localConfiguration, target restoreProfile, r Receipt) *os.File {
	if ctx.Err() != nil || !restorePolicyMatchesSource(target, source.profile) ||
		target.sourceScope != r.Scope || r.Version != source.receiptVersion() || r.Status != LocalPublished ||
		r.Scope == "" || r.Scope != scopeForRoot(source.fingerprint, parent) {
		return nil
	}
	if target.version == 2 {
		return strongRestoreSnapshotAt(ctx, parent, r)
	}
	return verifiedSnapshotAt(ctx, parent, r)
}
