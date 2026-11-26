package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
)

func buildSignedTestArtifact(t *testing.T, priv ed25519.PrivateKey, m domain.Manifest) (rawManifest, rawSig []byte, archivePath, binPath string) {
	t.Helper()
	tmp := t.TempDir()
	archivePath = filepath.Join(tmp, "opshub-release.tar.gz")
	if err := os.WriteFile(archivePath, []byte("fake-release-archive-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath = filepath.Join(tmp, "opshub-server")
	if err := os.WriteFile(binPath, []byte("fake-staged-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	sha, sz, err := infra.FileSHA256(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if m.Artifacts == nil {
		m.Artifacts = map[string]domain.ArtifactSpec{
			"linux/amd64": {
				OS:     "linux",
				Arch:   "amd64",
				URL:    "https://releases.opshub.test/opshub.tar.gz",
				SHA256: sha,
				Size:   sz,
			},
		}
	}
	rawManifest, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, rawManifest)
	rawSig = []byte(hex.EncodeToString(sig))
	return rawManifest, rawSig, archivePath, binPath
}

func TestFaultInjection_1_SignatureEditionArchHashVersionAndEEPubkeyLock(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const currentFP = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const rotatedFP = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	baseManifest := domain.Manifest{
		SchemaVersion:  1,
		Version:        "v2.2.0",
		Edition:        "ee",
		Commit:         "abc1234",
		MinFromVersion: "v2.0.0",
	}
	rawManifest, rawSig, archivePath, binPath := buildSignedTestArtifact(t, priv, baseManifest)

	okProbe := func(context.Context, string) (*domain.BinaryVersionProbe, error) {
		return &domain.BinaryVersionProbe{
			Version:                     "v2.2.0",
			Commit:                      "abc1234",
			Edition:                     "ee",
			OS:                          "linux",
			Arch:                        "amd64",
			LicensePublicKeyFingerprint: currentFP,
		}, nil
	}

	baseOpts := VerifyOptions{
		CurrentVersion:            "v2.1.0",
		CurrentEdition:            "ee",
		CurrentOS:                 "linux",
		CurrentArch:               "amd64",
		CurrentLicensePubkeyFP:    currentFP,
		EnforceLicensePubkeyMatch: true,
		ReleasePublicKey:          pub,
		RawManifest:               rawManifest,
		RawSignature:              rawSig,
		ArchivePath:               archivePath,
		StagedBinaryPath:          binPath,
		ProbeBinary:               okProbe,
	}

	// 1. Happy path: all 5 gates pass in strict canonical 1 -> 2 -> 3 -> 4 -> 5 order ([BUG-V21-04]).
	m, res, err := VerifyFiveGates(context.Background(), baseOpts)
	if err != nil || !res.Passed || m == nil || m.Version != "v2.2.0" {
		t.Fatalf("expected all 5 gates to pass, got err=%v res=%+v", err, res)
	}
	wantGates := []string{
		"ed25519_signature",
		"edition_match",
		"arch_and_binary_integrity",
		"version_monotonic",
		"license_pubkey_fingerprint",
	}
	if len(res.Checks) != len(wantGates) {
		t.Fatalf("expected %d checks, got %d: %+v", len(wantGates), len(res.Checks), res.Checks)
	}
	for i, wantGate := range wantGates {
		if res.Checks[i].Gate != wantGate {
			t.Fatalf("check[%d].Gate = %q, want %q (full order: %+v)", i, res.Checks[i].Gate, wantGate, res.Checks)
		}
	}

	// 2. 1-byte flip in manifest.json -> UPGRADE_SIGNATURE_INVALID.
	tampered := append([]byte(nil), rawManifest...)
	tampered[len(tampered)-2] ^= 0x01
	opts := baseOpts
	opts.RawManifest = tampered
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on 1-byte tamper, got %v", err)
	}

	// 3. Wrong signing key -> UPGRADE_SIGNATURE_INVALID.
	opts = baseOpts
	opts.RawSignature = []byte(hex.EncodeToString(ed25519.Sign(otherPriv, rawManifest)))
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on wrong key, got %v", err)
	}

	// 4. Cross-edition: CE server receiving EE manifest -> UPGRADE_EDITION_MISMATCH.
	opts = baseOpts
	opts.CurrentEdition = "ce"
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrEditionMismatch) {
		t.Fatalf("expected ErrEditionMismatch (CE vs EE), got %v", err)
	}

	// 5. Cross-edition: EE server receiving CE manifest -> UPGRADE_EDITION_MISMATCH.
	ceManifest := baseManifest
	ceManifest.Edition = "ce"
	ceRaw, ceSig, ceArc, ceBin := buildSignedTestArtifact(t, priv, ceManifest)
	opts = baseOpts
	opts.RawManifest, opts.RawSignature, opts.ArchivePath, opts.StagedBinaryPath = ceRaw, ceSig, ceArc, ceBin
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrEditionMismatch) {
		t.Fatalf("expected ErrEditionMismatch (EE vs CE), got %v", err)
	}

	// 6. Arch mismatch -> ErrArchMismatch.
	opts = baseOpts
	opts.CurrentArch = "arm64"
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrArchMismatch) {
		t.Fatalf("expected ErrArchMismatch, got %v", err)
	}

	// 7. Archive SHA-256 tamper -> ErrChecksumMismatch.
	badArc := filepath.Join(t.TempDir(), "tampered.tar.gz")
	_ = os.WriteFile(badArc, []byte("tampered-bytes"), 0o600)
	opts = baseOpts
	opts.ArchivePath = badArc
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	// 8. Staged binary `version --json` lies about edition -> ErrBinaryProbeMismatch.
	opts = baseOpts
	opts.ProbeBinary = func(context.Context, string) (*domain.BinaryVersionProbe, error) {
		return &domain.BinaryVersionProbe{Version: "v2.2.0", Edition: "ce", OS: "linux", Arch: "amd64"}, nil
	}
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrBinaryProbeMismatch) {
		t.Fatalf("expected ErrBinaryProbeMismatch, got %v", err)
	}

	// 9. Version downgrade -> ErrVersionNotNewer.
	opts = baseOpts
	opts.CurrentVersion = "v2.2.0"
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrVersionNotNewer) {
		t.Fatalf("expected ErrVersionNotNewer on equal/older version, got %v", err)
	}

	// 10. Below min_from_version -> ErrMinVersionNotMet.
	opts = baseOpts
	opts.CurrentVersion = "v1.9.5"
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrMinVersionNotMet) {
		t.Fatalf("expected ErrMinVersionNotMet, got %v", err)
	}

	// 11. EE license_public_key_fingerprint mismatch: blocked by default (409 UPGRADE_PUBKEY_MISMATCH).
	rotatedProbe := func(context.Context, string) (*domain.BinaryVersionProbe, error) {
		return &domain.BinaryVersionProbe{
			Version:                     "v2.2.0",
			Commit:                      "abc1234",
			Edition:                     "ee",
			OS:                          "linux",
			Arch:                        "amd64",
			LicensePublicKeyFingerprint: rotatedFP,
		}, nil
	}
	opts = baseOpts
	opts.ProbeBinary = rotatedProbe
	var pkErr *domain.PubkeyMismatchError
	if _, res, err := VerifyFiveGates(context.Background(), opts); !errors.As(err, &pkErr) || !res.PubkeyRotationRequired {
		t.Fatalf("expected PubkeyMismatchError + PubkeyRotationRequired=true, got err=%v res=%+v", err, res)
	}

	// 12. allow_pubkey_rotation=true with wrong phrase STILL blocked!
	opts.AllowPubkeyRotation = true
	opts.ConfirmRotationPhrase = "WRONG"
	if _, _, err := VerifyFiveGates(context.Background(), opts); !errors.Is(err, domain.ErrPubkeyMismatch) {
		t.Fatalf("expected ErrPubkeyMismatch with wrong rotation phrase, got %v", err)
	}

	// 13. allow_pubkey_rotation=true + "ROTATE-KEY" succeeds!
	opts.ConfirmRotationPhrase = domain.PubkeyRotationConfirmPhrase
	if _, res, err := VerifyFiveGates(context.Background(), opts); err != nil || !res.Passed || !res.PubkeyRotationRequired {
		t.Fatalf("expected explicit ROTATE-KEY confirmation to pass, got err=%v res=%+v", err, res)
	}
}
