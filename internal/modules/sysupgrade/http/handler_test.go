package http

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	upgradeapp "opshub/internal/modules/sysupgrade/app"
	upgradedomain "opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
	"opshub/internal/server/store"
)

func makeTestTarGz(t *testing.T, serverBinContent string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name: "opshub-server",
		Mode: 0o755,
		Size: int64(len(serverBinContent)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(serverBinContent)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestUpgradeHTTP_CheckUpdatesToggle_OfflineUpload_Start_And_ResetHalted(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	_ = os.MkdirAll(dataDir, 0o700)
	dbPath := filepath.Join(dataDir, "opshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	liveBin := filepath.Join(tmp, "opshub-server")
	_ = os.WriteFile(liveBin, []byte("old-server-bin"), 0o755)

	arcBytes, arcSHA := makeTestTarGz(t, "new-v2.2.0-bin")
	key := runtime.GOOS + "/" + runtime.GOARCH

	var outboundHits atomic.Int32
	manifest := upgradedomain.Manifest{
		SchemaVersion:  1,
		Version:        "v2.2.0",
		Edition:        "ce",
		Commit:         "deadbeef",
		MinFromVersion: "v2.0.0",
		Artifacts: map[string]upgradedomain.ArtifactSpec{
			key: {
				OS:     runtime.GOOS,
				Arch:   runtime.GOARCH,
				SHA256: arcSHA,
				Size:   int64(len(arcBytes)),
			},
		},
	}
	rawManifest, _ := json.Marshal(manifest)
	rawSig := []byte(hex.EncodeToString(ed25519.Sign(priv, rawManifest)))

	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outboundHits.Add(1)
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(rawManifest)
		case "/manifest.json.sig":
			_, _ = w.Write(rawSig)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer relSrv.Close()

	var checkEnabled atomic.Bool
	var launchedID string
	svc := upgradeapp.NewService(upgradeapp.ServiceConfig{
		DataDir:            dataDir,
		BinaryPath:         liveBin,
		DBDriver:           "sqlite",
		DBDSN:              dbPath,
		DB:                 st.PlatformDB(),
		CurrentVersion:     "v2.1.0",
		CurrentEdition:     "ce",
		ReleasePublicKey:   pub,
		DefaultManifestURL: relSrv.URL + "/manifest.json",
		CheckUpdatesEnabledFn: func(context.Context) bool {
			return checkEnabled.Load()
		},
		DiskSpaceFn: func(string) (uint64, error) { return 4 << 30, nil },
		ProbeBinary: func(context.Context, string) (*upgradedomain.BinaryVersionProbe, error) {
			return &upgradedomain.BinaryVersionProbe{
				Version: "v2.2.0",
				Edition: "ce",
				OS:      runtime.GOOS,
				Arch:    runtime.GOARCH,
			}, nil
		},
		LaunchSupervisorFn: func(_ context.Context, _, upgradeID, _, _ string) error {
			launchedID = upgradeID
			return nil
		},
	})
	h := NewHandler(svc)

	// 1. When check_updates_enabled == false, non-manual Check must make ZERO outbound HTTP requests.
	if _, err := svc.Check(context.Background(), false, ""); err != nil {
		t.Fatalf("non-manual Check: %v", err)
	}
	if outboundHits.Load() != 0 {
		t.Fatalf("expected 0 outbound hits when check_updates_enabled=false, got %d", outboundHits.Load())
	}

	// 2. Manual POST /api/system/upgrade/check succeeds and verifies signature.
	rec := httptest.NewRecorder()
	h.Check(rec, httptest.NewRequest(http.MethodPost, "/api/system/upgrade/check", nil))
	if rec.Code != http.StatusOK || outboundHits.Load() == 0 {
		t.Fatalf("manual Check failed: code=%d hits=%d body=%s", rec.Code, outboundHits.Load(), rec.Body.String())
	}

	// 3. Offline multipart upload -> staged_id returned.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("package", "opshub-v2.2.0.tar.gz")
	_, _ = fw.Write(arcBytes)
	_ = mw.WriteField("manifest", string(rawManifest))
	_ = mw.WriteField("signature", string(rawSig))
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/upload", &body)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upRec := httptest.NewRecorder()
	h.Upload(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("Upload failed: %d %s", upRec.Code, upRec.Body.String())
	}
	var upRes upgradedomain.UploadResult
	if err := json.Unmarshal(upRec.Body.Bytes(), &upRes); err != nil || upRes.StagedID == "" {
		t.Fatalf("invalid Upload response: %v %s", err, upRec.Body.String())
	}

	// 4. Preflight on staged offline package passes.
	pfBody, _ := json.Marshal(upgradedomain.PreflightRequest{Source: "offline", StagedID: upRes.StagedID})
	pfReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/preflight", bytes.NewReader(pfBody))
	pfReq.Header.Set("Content-Type", "application/json")
	pfRec := httptest.NewRecorder()
	h.Preflight(pfRec, pfReq)
	if pfRec.Code != http.StatusOK || !strings.Contains(pfRec.Body.String(), `"ready":true`) {
		t.Fatalf("Preflight failed: %d %s", pfRec.Code, pfRec.Body.String())
	}

	// 5. Start launches detached supervisor and returns 202 Accepted.
	stBody, _ := json.Marshal(upgradedomain.StartRequest{Source: "offline", StagedID: upRes.StagedID})
	stReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/start", bytes.NewReader(stBody))
	stReq.Header.Set("Content-Type", "application/json")
	stRec := httptest.NewRecorder()
	h.Start(stRec, stReq, "owner")
	if stRec.Code != http.StatusAccepted || launchedID == "" {
		t.Fatalf("Start failed: code=%d launchedID=%q body=%s", stRec.Code, launchedID, stRec.Body.String())
	}

	// 6. Reset-halted requires ROLLBACK_FAILED_HALTED state AND exact confirm phrase.
	stateStore := infra.NewStateStore(dataDir)
	_ = stateStore.SaveState(&upgradedomain.UpgradeState{
		UpgradeID: "upg-halted",
		State:     upgradedomain.StateRollbackFailedHalted,
		Error:     "rollback failed",
	})
	badResetReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/reset-halted", strings.NewReader(`{"confirm_phrase":"wrong"}`))
	badResetReq.Header.Set("Content-Type", "application/json")
	badResetRec := httptest.NewRecorder()
	h.ResetHalted(badResetRec, badResetReq, "owner")
	if badResetRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on wrong confirm phrase, got %d", badResetRec.Code)
	}

	okResetReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/reset-halted", strings.NewReader(`{"confirm_phrase":"I-RECOVERED-MANUALLY"}`))
	okResetReq.Header.Set("Content-Type", "application/json")
	okResetRec := httptest.NewRecorder()
	h.ResetHalted(okResetRec, okResetReq, "owner")
	if okResetRec.Code != http.StatusOK || !strings.Contains(okResetRec.Body.String(), `"state":"IDLE"`) {
		t.Fatalf("expected 200 IDLE on valid reset-halted, got %d %s", okResetRec.Code, okResetRec.Body.String())
	}
}

// [R2-P1-2] Verifies EE pubkey mismatch 409 responses from BOTH /upload and /preflight
// carry full staged_id, manifest, verification (gate=license_pubkey_fingerprint), and REAL preflight
// in error.details, allowing /start with ROTATE-KEY to proceed without re-uploading, while still
// faithfully surfacing preflight.passed=false when a real preflight check fails.
func TestUpgradeHTTP_EEPubkeyMismatch409PassesThroughStagedIDAndPreflightAndAllowsRotateKeyStart(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	_ = os.MkdirAll(dataDir, 0o700)
	dbPath := filepath.Join(dataDir, "opshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	liveBin := filepath.Join(tmp, "opshub-server")
	_ = os.WriteFile(liveBin, []byte("old-ee-bin"), 0o755)

	arcBytes, arcSHA := makeTestTarGz(t, "new-v2.2.0-ee-bin")
	key := runtime.GOOS + "/" + runtime.GOARCH
	manifest := upgradedomain.Manifest{
		SchemaVersion:  1,
		Version:        "v2.2.0-ee",
		Edition:        "ee",
		Commit:         "ee2200ff",
		MinFromVersion: "v2.0.0",
		Artifacts: map[string]upgradedomain.ArtifactSpec{
			key: {
				OS:     runtime.GOOS,
				Arch:   runtime.GOARCH,
				SHA256: arcSHA,
				Size:   int64(len(arcBytes)),
			},
		},
	}
	rawManifest, _ := json.Marshal(manifest)
	rawSig := []byte(hex.EncodeToString(ed25519.Sign(priv, rawManifest)))

	var freeBytes atomic.Uint64
	freeBytes.Store(4 << 30)
	var launchedID string

	svc := upgradeapp.NewService(upgradeapp.ServiceConfig{
		DataDir:                     dataDir,
		BinaryPath:                  liveBin,
		DBDriver:                    "sqlite",
		DBDSN:                       dbPath,
		DB:                          st.PlatformDB(),
		CurrentVersion:              "v2.1.0-ee",
		CurrentEdition:              "ee",
		LicensePublicKeyFingerprint: "1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa",
		ReleasePublicKey:            pub,
		DiskSpaceFn:                 func(string) (uint64, error) { return freeBytes.Load(), nil },
		ProbeBinary: func(context.Context, string) (*upgradedomain.BinaryVersionProbe, error) {
			return &upgradedomain.BinaryVersionProbe{
				Version:                     "v2.2.0-ee",
				Edition:                     "ee",
				OS:                          runtime.GOOS,
				Arch:                        runtime.GOARCH,
				LicensePublicKeyFingerprint: "2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb",
			}, nil
		},
		LaunchSupervisorFn: func(_ context.Context, _, upgradeID, _, _ string) error {
			launchedID = upgradeID
			return nil
		},
	})
	h := NewHandler(svc)

	type mismatchEnvelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Details struct {
				CurrentFingerprint string                           `json:"current_fingerprint"`
				StagedFingerprint  string                           `json:"staged_fingerprint"`
				StagedID           string                           `json:"staged_id"`
				Manifest           *upgradedomain.Manifest          `json:"manifest"`
				Verification       upgradedomain.VerificationResult `json:"verification"`
				Preflight          upgradedomain.PreflightResult    `json:"preflight"`
			} `json:"details"`
		} `json:"error"`
	}

	// 1. Offline upload with mismatched EE pubkey -> 409 UPGRADE_PUBKEY_MISMATCH carrying full details.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("package", "opshub-v2.2.0-ee.tar.gz")
	_, _ = fw.Write(arcBytes)
	_ = mw.WriteField("manifest", string(rawManifest))
	_ = mw.WriteField("signature", string(rawSig))
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/upload", &body)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upRec := httptest.NewRecorder()
	h.Upload(upRec, upReq)
	if upRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on EE pubkey mismatch upload, got %d: %s", upRec.Code, upRec.Body.String())
	}
	var upEnv mismatchEnvelope
	if err := json.Unmarshal(upRec.Body.Bytes(), &upEnv); err != nil {
		t.Fatalf("decode 409 upload body: %v (%s)", err, upRec.Body.String())
	}
	if upEnv.Error.Code != "UPGRADE_PUBKEY_MISMATCH" {
		t.Fatalf("expected UPGRADE_PUBKEY_MISMATCH, got %q", upEnv.Error.Code)
	}
	d := upEnv.Error.Details
	if d.StagedID == "" || d.Manifest == nil || d.Manifest.Version != "v2.2.0-ee" {
		t.Fatalf("expected staged_id and manifest in 409 details, got %+v", d)
	}
	if !d.Verification.PubkeyRotationRequired {
		t.Fatalf("expected verification.pubkey_rotation_required=true, got %+v", d.Verification)
	}
	foundPubkeyGate := false
	for _, c := range d.Verification.Checks {
		if c.Gate == "license_pubkey_fingerprint" && !c.Passed {
			foundPubkeyGate = true
		}
	}
	if !foundPubkeyGate {
		t.Fatalf("expected failed gate license_pubkey_fingerprint in verification.checks, got %+v", d.Verification.Checks)
	}
	if !d.Preflight.Passed || len(d.Preflight.Checks) == 0 {
		t.Fatalf("expected real passing preflight in 409 upload details, got %+v", d.Preflight)
	}

	// 2. /preflight on same staged_id with insufficient disk space -> 409 MUST carry real preflight.passed=false!
	freeBytes.Store(1 << 20) // 1 MiB -> disk space preflight fails
	pfBody, _ := json.Marshal(upgradedomain.PreflightRequest{Source: "offline", StagedID: d.StagedID})
	pfReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/preflight", bytes.NewReader(pfBody))
	pfReq.Header.Set("Content-Type", "application/json")
	pfRec := httptest.NewRecorder()
	h.Preflight(pfRec, pfReq)
	if pfRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on EE pubkey mismatch preflight, got %d: %s", pfRec.Code, pfRec.Body.String())
	}
	var pfEnv mismatchEnvelope
	if err := json.Unmarshal(pfRec.Body.Bytes(), &pfEnv); err != nil {
		t.Fatalf("decode 409 preflight body: %v", err)
	}
	if pfEnv.Error.Details.StagedID != d.StagedID {
		t.Fatalf("expected staged_id=%q in preflight 409 details, got %q", d.StagedID, pfEnv.Error.Details.StagedID)
	}
	if pfEnv.Error.Details.Preflight.Passed {
		t.Fatalf("expected real preflight.passed=false when disk space is 1 MiB, got %+v", pfEnv.Error.Details.Preflight)
	}

	// 3. Restore disk space and call /start using the staged_id from the 409 upload + ROTATE-KEY (no re-upload!).
	freeBytes.Store(4 << 30)
	stBody, _ := json.Marshal(upgradedomain.StartRequest{
		Source:                "offline",
		StagedID:              d.StagedID,
		AllowPubkeyRotation:   true,
		ConfirmRotationPhrase: "ROTATE-KEY",
	})
	stReq := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/start", bytes.NewReader(stBody))
	stReq.Header.Set("Content-Type", "application/json")
	stRec := httptest.NewRecorder()
	h.Start(stRec, stReq, "owner")
	if stRec.Code != http.StatusAccepted || launchedID == "" {
		t.Fatalf("expected 202 Accepted on /start with staged_id + ROTATE-KEY, got %d (launched=%q): %s", stRec.Code, launchedID, stRec.Body.String())
	}
}
