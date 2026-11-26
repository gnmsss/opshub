package mariadbbackup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestManualMariaDBLinuxSnapshotIsSealedAndReused(t *testing.T) {
	if os.Getenv("OPSHUB_MARIADB_LOCAL_FS_TEST") != "1" || os.Geteuid() == 0 {
		t.Skip("explicit ordinary-user Linux temp filesystem fixture only")
	}
	dir := t.TempDir()
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal("test directory unavailable")
	}
	defer root.Close()
	r, a, b := evidenceFixture(t)
	file := filepath.Join(dir, r.Archive)
	if err := os.WriteFile(file, a, 0400); err != nil {
		t.Fatal("could not create scoped test archive")
	}
	snap := verifiedSnapshotAt(t.Context(), int(root.Fd()), r)
	if snap == nil {
		t.Fatal("same intact archive not snapshotted")
	}
	defer snap.Close()
	if _, err = snap.WriteAt([]byte{0}, 0); err == nil {
		t.Fatal("verified snapshot remains writable")
	}
	if err = os.Remove(file); err != nil || os.WriteFile(file, b, 0400) != nil {
		t.Fatal("could not replace owned fixture")
	}
	if second := verifiedSnapshotAt(t.Context(), int(root.Fd()), r); second != nil {
		second.Close()
		t.Fatal("different equal-length archive accepted")
	}
	out := make([]byte, len(a))
	if _, err = snap.ReadAt(out, 0); err != nil || !bytes.Equal(out, a) {
		t.Fatal("retained snapshot changed after pathname replacement")
	}
	if err = os.Remove(file); err != nil || os.Symlink("missing", file) != nil {
		t.Fatal("could not construct owned test symlink")
	}
	if second := verifiedSnapshotAt(t.Context(), int(root.Fd()), r); second != nil {
		second.Close()
		t.Fatal("symbolic archive accepted")
	}
}

func TestMariaDBRestoreAdmissionSealedFixtureFeedsOnlyOriginalBytes(t *testing.T) {
	if os.Getenv("OPSHUB_MARIADB_LOCAL_FS_TEST") != "1" || os.Geteuid() == 0 {
		t.Skip("explicit ordinary-user Linux temp filesystem fixture only")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("could not set fixture directory mode")
	}
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	p, ok := parseProfile([]byte(validFixturesForRestore))
	target, targetOK := parseRestoreProfile([]byte(syntheticRestorePolicy()))
	source := localConfiguration{profile: p, fingerprint: sha256.Sum256([]byte(validFixturesForRestore))}
	if !ok || !targetOK {
		t.Fatal("fixture profiles invalid")
	}
	target.sourceScope = scopeForRoot(source.fingerprint, int(root.Fd()))
	r, original, replacement := evidenceFixture(t)
	r.Scope = target.sourceScope
	filename := filepath.Join(dir, r.Archive)
	if err := os.WriteFile(filename, original, 0400); err != nil {
		t.Fatal(err)
	}
	snapshotAt := func(tp restoreProfile, receipt Receipt) *os.File {
		return restoreSnapshotAt(t.Context(), int(root.Fd()), source, tp, receipt)
	}
	// This consumption only exists inside the test. No executable or SQL.
	calls := 0
	mock := func(snapshot *os.File) {
		if snapshot == nil {
			return
		}
		defer snapshot.Close()
		calls++
		stream, err := gzip.NewReader(snapshot)
		if err != nil {
			t.Fatal("not the verified rewound gzip")
		}
		defer stream.Close()
		text, err := io.ReadAll(stream)
		if err != nil || string(text) != "fixture AA" {
			t.Fatal("consumer did not receive the held exact original payload")
		}
	}
	for _, edit := range []func(*restoreProfile, *Receipt){
		func(tp *restoreProfile, r *Receipt) { tp.database = "wrong" },
		func(tp *restoreProfile, r *Receipt) { tp.endpoint = source.endpoint },
		func(tp *restoreProfile, r *Receipt) { r.Version++ },
		func(tp *restoreProfile, r *Receipt) { r.Status = DumpUnconfirmed },
		func(tp *restoreProfile, r *Receipt) { r.Scope = strings.Repeat("9", 64) },
	} {
		badTarget, badReceipt := target, r
		edit(&badTarget, &badReceipt)
		mock(snapshotAt(badTarget, badReceipt))
	}
	if calls != 0 {
		t.Fatal("invalid input reached synthetic consumer")
	}
	closed, cancel := context.WithCancel(t.Context())
	cancel()
	mock(restoreSnapshotAt(closed, int(root.Fd()), source, target, r))
	if calls != 0 {
		t.Fatal("canceled input reached synthetic consumer")
	}
	snapshot := snapshotAt(target, r)
	if snapshot == nil {
		t.Fatal("original protected fixture did not admit")
	}
	if _, err := snapshot.WriteAt([]byte{0}, 0); err == nil {
		snapshot.Close()
		t.Fatal("held snapshot was writable")
	}
	if os.Remove(filename) != nil || os.WriteFile(filename, replacement, 0400) != nil {
		snapshot.Close()
		t.Fatal("could not replace synthetic archive")
	}
	mock(snapshotAt(target, r))
	if calls != 0 {
		snapshot.Close()
		t.Fatal("different equal-length gzip reached synthetic consumer")
	}
	mock(snapshot)
	if calls != 1 {
		t.Fatal("held original was not consumed exactly once")
	}
}

// The verified archive uses the real filesystem + seal implementation here.
// The certificate path is tested separately; no fake TLS is represented as a
// valid connection and neither descriptor is used to run a program.
func TestMariaDBRestoreAttemptConsumesOnlyHeldLinuxSnapshot(t *testing.T) {
	if os.Getenv("OPSHUB_MARIADB_LOCAL_FS_TEST") != "1" || os.Geteuid() == 0 {
		t.Skip("explicit ordinary-user Linux temp filesystem fixture only")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r, original, replacement := evidenceFixture(t)
	r.Version = pinnedReceiptVersion
	name := filepath.Join(dir, r.Archive)
	if err := os.WriteFile(name, original, 0400); err != nil {
		t.Fatal(err)
	}
	snapshot := strongRestoreSnapshotAt(t.Context(), int(root.Fd()), r)
	if snapshot == nil {
		t.Fatal("no verified non-executable snapshot (requires Linux NOEXEC_SEAL)")
	}
	trust, err := os.Open(dir)
	if err != nil {
		snapshot.Close()
		t.Fatal(err)
	}
	unused, err := os.Open(dir)
	if err != nil {
		snapshot.Close()
		trust.Close()
		t.Fatal(err)
	}
	h := &restoreInput{snapshot: snapshot, client: unused, ca: trust, receipt: r, pinnedUntil: time.Now().Add(time.Minute), policy: restoreProfile{version: 2, sourceScope: r.Scope, endpoint: netip.MustParseAddrPort("127.0.0.1:3327")}}
	defer h.close()
	if os.Remove(name) != nil || os.WriteFile(name, replacement, 0400) != nil {
		t.Fatal("cannot replace original test path")
	}
	// Recheck that a pathname substitution cannot alter the SQL staging or
	// relax the non-executable option on a second held descriptor.
	staged, count := h.stageSQL(t.Context())
	if staged == nil {
		t.Fatal("verified archive did not stage SQL")
	}
	defer staged.Close()
	if count != 10 || !strongRestoreSnapshotValid(staged, count) {
		t.Fatal("staged SQL opened an unsafe descriptor")
	}
	const stageNonce = "0123456789abcdef0123456789abcdef"
	session := &inertRestoreSession{response: strings.NewReader(stageNonce + "\n")}
	if handoffAfterRestoreGuard(t.Context(), session, io.NewSectionReader(staged, 0, count), count, "fixture_db", "fixture_user", stageNonce) != restoreGuardInputSentUnverified ||
		len(session.writes) != 2 || string(session.writes[1]) != "fixture AA" {
		t.Fatal("guarded handoff did not consume the exact SQL without an execution claim")
	}
	calls := 0
	var st unix.Stat_t
	if unix.Fstat(int(root.Fd()), &st) != nil {
		t.Fatal("cannot stat test directory")
	}
	claim := restoreClaimIdentity{dev: uint64(st.Dev), ino: st.Ino}
	if !claimRootMatches(int(root.Fd()), claim) {
		t.Skip("test directory must be eligible ext4/XFS/Btrfs for full claim-to-reader fixture")
	}
	mock := func(_ context.Context, rr io.Reader, report func(restoreRunnerEvent)) error {
		calls++
		report(restoreRunnerStarted)
		got, err := io.ReadAll(rr)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatal("wrong held input")
		}
		report(restoreRunnerFinished)
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h.policy.version = 1
	if h.probeAt(t.Context(), int(root.Fd()), claim, mock) != restoreNotStarted || calls != 0 {
		t.Fatal("legacy input dispatched")
	}
	h.policy.version = 2
	if h.probeAt(ctx, int(root.Fd()), claim, mock) != restoreNotStarted || calls != 0 {
		t.Fatal("canceled input dispatched")
	}
	// The ambiguous reservation must never call the runner; use a separate
	// admission object only to preserve the positive sealing fixture below.
	denied := &restoreInput{snapshot: snapshot, client: unused, ca: trust, receipt: r, pinnedUntil: h.pinnedUntil, policy: h.policy}
	if denied.probeAt(t.Context(), int(root.Fd()), restoreClaimIdentity{}, mock) != restoreDispatchProtected ||
		denied.probeAt(t.Context(), int(root.Fd()), claim, mock) != restoreAttemptAlreadyClaimed || calls != 0 {
		t.Fatal("unconfirmed durable claim allowed dispatch or retry")
	}
	if h.probeAt(t.Context(), int(root.Fd()), claim, mock) != restoreStreamConsumedUnverified || h.probeAt(t.Context(), int(root.Fd()), claim, mock) != restoreAttemptAlreadyClaimed || calls != 1 {
		t.Fatal("exact held input was not consumed once without success claim")
	}
	// New admission and a freshly opened directory simulate restarting with
	// no memory of the first dispatch. The final marker blocks that path.
	reopened, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted := &restoreInput{snapshot: snapshot, client: unused, ca: trust, receipt: r, pinnedUntil: h.pinnedUntil, policy: h.policy}
	if restarted.probeAt(t.Context(), int(reopened.Fd()), claim, mock) != restoreDispatchProtected || calls != 1 {
		t.Fatal("fresh state re-dispatched the reserved slot")
	}
}

func TestMariaDBStrongRestoreSnapshotCannotBecomeExecutable(t *testing.T) {
	if os.Getenv("OPSHUB_MARIADB_LOCAL_FS_TEST") != "1" || os.Geteuid() == 0 {
		t.Skip("explicit ordinary-user Linux temporary filesystem fixture only")
	}
	root, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r, original, _ := evidenceFixture(t)
	if err := os.WriteFile(filepath.Join(root.Name(), r.Archive), original, 0400); err != nil {
		t.Fatal(err)
	}
	strong := strongRestoreSnapshotAt(t.Context(), int(root.Fd()), r)
	if strong == nil {
		t.Fatal("strong snapshot requires kernel MFD_NOEXEC_SEAL support")
	}
	defer strong.Close()
	if !strongRestoreSnapshotValid(strong, r.Bytes) || strongRestoreSnapshotValid(strong, r.Bytes-1) {
		t.Fatal("strong admission accepted wrong identity/size or rejected exact held snapshot")
	}
	if err := strong.Chmod(0700); err == nil {
		t.Fatal("strong snapshot gained execute permission")
	}
	if !strongRestoreSnapshotValid(strong, r.Bytes) {
		t.Fatal("rejected mode change broke seals or mode")
	}
	if _, err := strong.WriteAt([]byte{0}, 0); err == nil {
		t.Fatal("strong snapshot changed bytes")
	}
	got, err := io.ReadAll(strong)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatal("strong held bytes differ")
	}

	// Explicit executable creation avoids ambient vm.memfd_noexec defaults.
	// A restrictive kernel may deny MFD_EXEC, which is itself safe; do not alter
	// sysctls. When permitted, add only byte seals, then make the mode 0600.
	fd, err := unix.MemfdCreate("legacy-test-only", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_EXEC)
	if err != nil {
		return
	}
	legacy := os.NewFile(uintptr(fd), "legacy-test-only")
	if legacy == nil {
		unix.Close(fd)
		t.Fatal("fixture memfd")
	}
	defer legacy.Close()
	if n, err := legacy.Write(original); err != nil || n != len(original) || legacy.Chmod(0600) != nil || !sealExactFile(legacy) {
		t.Fatal("cannot prepare byte-only legacy fixture")
	}
	if strongRestoreSnapshotValid(legacy, r.Bytes) {
		t.Fatal("mode and byte seals without F_SEAL_EXEC qualified")
	}
}
