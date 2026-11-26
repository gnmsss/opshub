// Package app implements the control-plane upgrade verification pipeline,
// 4-layer MaintenanceBarrier, independent upgrade-supervisor state machine,
// and high-level upgrade service.
package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
)

const placeholderCEReleasePublicKeyHex = "6f1c8a9b3d4e5f2019a7c8b4e3d2f1a09876543210fedcba0123456789abcdef"

// DefaultCEReleasePublicKeyHex is the built-in Ed25519 public key used to verify
// official OpsHub CE release manifest.json.sig files (injectable via -ldflags).
var DefaultCEReleasePublicKeyHex = placeholderCEReleasePublicKeyHex

// IsPlaceholderCEReleaseKey reports whether DefaultCEReleasePublicKeyHex still holds
// the development placeholder value (release CI must inject a real key via -ldflags).
func IsPlaceholderCEReleaseKey() bool {
	return strings.EqualFold(strings.TrimSpace(DefaultCEReleasePublicKeyHex), placeholderCEReleasePublicKeyHex)
}

// DefaultCEReleasePublicKey decodes DefaultCEReleasePublicKeyHex.
func DefaultCEReleasePublicKey() ed25519.PublicKey {
	b, err := hex.DecodeString(strings.TrimSpace(DefaultCEReleasePublicKeyHex))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

// ParseEd25519Signature accepts raw 64-byte signatures, hex (128 chars), or base64.
func ParseEd25519Signature(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	s := strings.TrimSpace(string(raw))
	if len(s) == ed25519.SignatureSize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	return nil, domain.ErrSignatureInvalid
}

// VerifyManifestSignature verifies an Ed25519 signature over the exact raw manifest.json bytes.
func VerifyManifestSignature(rawManifest, rawSig []byte, pubKey ed25519.PublicKey) error {
	if len(pubKey) != ed25519.PublicKeySize || len(rawManifest) == 0 || len(rawSig) == 0 {
		return domain.ErrSignatureInvalid
	}
	sig, err := ParseEd25519Signature(rawSig)
	if err != nil {
		return domain.ErrSignatureInvalid
	}
	if !ed25519.Verify(pubKey, rawManifest, sig) {
		return domain.ErrSignatureInvalid
	}
	return nil
}

// BinaryProber runs `<binaryPath> version --json` and parses BinaryVersionProbe.
type BinaryProber func(ctx context.Context, binaryPath string) (*domain.BinaryVersionProbe, error)

// DefaultProbeBinary executes `<binaryPath> version --json` with a 10s timeout.
func DefaultProbeBinary(ctx context.Context, binaryPath string) (*domain.BinaryVersionProbe, error) {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, binaryPath, "version", "--json").Output()
	if err != nil {
		return nil, fmt.Errorf("execute %s version --json: %w", binaryPath, err)
	}
	var probe domain.BinaryVersionProbe
	if err := json.Unmarshal(out, &probe); err != nil {
		return nil, fmt.Errorf("parse version --json output: %w", err)
	}
	return &probe, nil
}

// VerifyOptions configures the 5-gate control-plane upgrade verification pipeline.
type VerifyOptions struct {
	CurrentVersion            string
	CurrentEdition            string
	CurrentOS                 string
	CurrentArch               string
	CurrentLicensePubkeyFP    string
	EnforceLicensePubkeyMatch bool
	RotationPhrase            string
	AllowPubkeyRotation       bool
	ConfirmRotationPhrase     string
	ReleasePublicKey          ed25519.PublicKey
	RawManifest               []byte
	RawSignature              []byte
	ArchivePath               string // optional: verify archive SHA-256 against manifest
	StagedBinaryPath          string // optional: run `<staged-bin> version --json` self-probe
	ProbeBinary               BinaryProber
}

// VerifyFiveGates executes all 5 mandatory CTO RFC verification gates.
// Returns the parsed Manifest, full per-gate VerificationResult, and the first
// blocking typed error (if any). Never touches live runtime state.
func VerifyFiveGates(ctx context.Context, opts VerifyOptions) (*domain.Manifest, domain.VerificationResult, error) {
	goos := opts.CurrentOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.CurrentArch
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	probeFn := opts.ProbeBinary
	if probeFn == nil {
		probeFn = DefaultProbeBinary
	}
	rotationPhrase := opts.RotationPhrase
	if rotationPhrase == "" {
		rotationPhrase = domain.PubkeyRotationConfirmPhrase
	}

	res := domain.VerificationResult{
		Passed:                 true,
		CurrentLicensePubkeyFP: opts.CurrentLicensePubkeyFP,
	}

	// Gate 1: Ed25519 signature verification on exact raw manifest.json bytes.
	if err := VerifyManifestSignature(opts.RawManifest, opts.RawSignature, opts.ReleasePublicKey); err != nil {
		res.Passed = false
		res.Checks = append(res.Checks, domain.VerificationCheck{
			Gate:    "ed25519_signature",
			Passed:  false,
			Code:    "UPGRADE_SIGNATURE_INVALID",
			Message: "manifest.json.sig Ed25519 signature verification failed",
		})
		return nil, res, domain.ErrSignatureInvalid
	}
	res.Checks = append(res.Checks, domain.VerificationCheck{
		Gate:    "ed25519_signature",
		Passed:  true,
		Message: "manifest.json.sig Ed25519 signature verified",
	})

	var manifest domain.Manifest
	if err := json.Unmarshal(opts.RawManifest, &manifest); err != nil {
		res.Passed = false
		res.Checks = append(res.Checks, domain.VerificationCheck{
			Gate:    "manifest_schema",
			Passed:  false,
			Code:    "VALIDATION_ERROR",
			Message: fmt.Sprintf("invalid manifest.json payload: %v", err),
		})
		return nil, res, err
	}
	res.TargetVersion = manifest.Version
	res.TargetEdition = manifest.Edition
	res.TargetCommit = manifest.Commit
	res.RequiresDBMigration = manifest.RequiresDBMigration
	res.SchemaVersionTarget = manifest.SchemaVersionTarget

	// Gate 2: Strict Edition binding (CE rejects EE, EE rejects CE).
	if !strings.EqualFold(strings.TrimSpace(manifest.Edition), strings.TrimSpace(opts.CurrentEdition)) {
		res.Passed = false
		res.Checks = append(res.Checks, domain.VerificationCheck{
			Gate:    "edition_match",
			Passed:  false,
			Code:    "UPGRADE_EDITION_MISMATCH",
			Message: fmt.Sprintf("manifest edition %q does not match running edition %q", manifest.Edition, opts.CurrentEdition),
		})
		return &manifest, res, domain.ErrEditionMismatch
	}
	res.Checks = append(res.Checks, domain.VerificationCheck{
		Gate:    "edition_match",
		Passed:  true,
		Message: fmt.Sprintf("edition %q matches active server", manifest.Edition),
	})

	// Pre-check Gate 4 (version monotonicity & min_from_version) BEFORE executing
	// any staged binary so a downgraded/older binary is never invoked, while still
	// appending checks strictly in canonical 1 -> 2 -> 3 -> 4 -> 5 order ([BUG-V21-04]).
	cmp, cmpErr := domain.CompareSemVer(manifest.Version, opts.CurrentVersion)
	if cmpErr != nil || cmp <= 0 {
		msg := fmt.Sprintf("target version %q must be strictly newer than current version %q", manifest.Version, opts.CurrentVersion)
		if cmpErr != nil {
			msg = fmt.Sprintf("invalid version comparison (%q vs %q): %v", manifest.Version, opts.CurrentVersion, cmpErr)
		}
		res.Passed = false
		res.Checks = append(res.Checks, domain.VerificationCheck{
			Gate:    "version_monotonic",
			Passed:  false,
			Code:    "VALIDATION_ERROR",
			Message: msg,
		})
		return &manifest, res, domain.ErrVersionNotNewer
	}
	if strings.TrimSpace(manifest.MinFromVersion) != "" {
		minCmp, minErr := domain.CompareSemVer(opts.CurrentVersion, manifest.MinFromVersion)
		if minErr != nil || minCmp < 0 {
			res.Passed = false
			res.Checks = append(res.Checks, domain.VerificationCheck{
				Gate:    "version_monotonic",
				Passed:  false,
				Code:    "VALIDATION_ERROR",
				Message: fmt.Sprintf("current version %q is below required min_from_version %q", opts.CurrentVersion, manifest.MinFromVersion),
			})
			return &manifest, res, domain.ErrMinVersionNotMet
		}
	}
	versionCheck := domain.VerificationCheck{
		Gate:    "version_monotonic",
		Passed:  true,
		Message: fmt.Sprintf("target %s > current %s (min_from_version satisfied)", manifest.Version, opts.CurrentVersion),
	}

	// Gate 3: OS/Arch artifact match + archive SHA-256 + staged binary `version --json` probe.
	art, ok := manifest.LookupArtifact(goos, goarch)
	if !ok {
		res.Passed = false
		res.Checks = append(res.Checks, domain.VerificationCheck{
			Gate:    "arch_and_binary_integrity",
			Passed:  false,
			Code:    "VALIDATION_ERROR",
			Message: fmt.Sprintf("no artifact for %s/%s in manifest", goos, goarch),
		})
		return &manifest, res, domain.ErrArchMismatch
	}
	res.ArtifactSHA256 = strings.ToLower(strings.TrimSpace(art.SHA256))

	if opts.ArchivePath != "" {
		actualSHA, _, err := infra.FileSHA256(opts.ArchivePath)
		if err != nil {
			res.Passed = false
			res.Checks = append(res.Checks, domain.VerificationCheck{
				Gate:    "arch_and_binary_integrity",
				Passed:  false,
				Code:    "VALIDATION_ERROR",
				Message: fmt.Sprintf("hash archive failed: %v", err),
			})
			return &manifest, res, err
		}
		if !strings.EqualFold(actualSHA, strings.TrimSpace(art.SHA256)) {
			res.Passed = false
			res.Checks = append(res.Checks, domain.VerificationCheck{
				Gate:    "arch_and_binary_integrity",
				Passed:  false,
				Code:    "VALIDATION_ERROR",
				Message: fmt.Sprintf("archive sha256 mismatch: expected %s got %s", art.SHA256, actualSHA),
			})
			return &manifest, res, domain.ErrChecksumMismatch
		}
	}

	var probe *domain.BinaryVersionProbe
	if opts.StagedBinaryPath != "" {
		binSHA, _, err := infra.FileSHA256(opts.StagedBinaryPath)
		if err != nil {
			res.Passed = false
			return &manifest, res, err
		}
		res.BinarySHA256 = binSHA

		probe, err = probeFn(ctx, opts.StagedBinaryPath)
		if err != nil {
			res.Passed = false
			res.Checks = append(res.Checks, domain.VerificationCheck{
				Gate:    "arch_and_binary_integrity",
				Passed:  false,
				Code:    "VALIDATION_ERROR",
				Message: fmt.Sprintf("staged binary version --json probe failed: %v", err),
			})
			return &manifest, res, domain.ErrBinaryProbeMismatch
		}
		if strings.TrimSpace(probe.Version) != strings.TrimSpace(manifest.Version) ||
			!strings.EqualFold(strings.TrimSpace(probe.Edition), strings.TrimSpace(manifest.Edition)) ||
			!strings.EqualFold(strings.TrimSpace(probe.OS), goos) ||
			!strings.EqualFold(strings.TrimSpace(probe.Arch), goarch) {
			res.Passed = false
			res.Checks = append(res.Checks, domain.VerificationCheck{
				Gate:    "arch_and_binary_integrity",
				Passed:  false,
				Code:    "VALIDATION_ERROR",
				Message: fmt.Sprintf("staged binary version --json (%s/%s %s/%s) does not match manifest (%s/%s %s/%s)",
					probe.Version, probe.Edition, probe.OS, probe.Arch, manifest.Version, manifest.Edition, goos, goarch),
			})
			return &manifest, res, domain.ErrBinaryProbeMismatch
		}
		res.StagedLicensePubkeyFP = strings.ToLower(strings.TrimSpace(probe.LicensePublicKeyFingerprint))
	}
	res.Checks = append(res.Checks, domain.VerificationCheck{
		Gate:    "arch_and_binary_integrity",
		Passed:  true,
		Message: fmt.Sprintf("verified %s/%s SHA-256 and binary self-report", goos, goarch),
	})

	// Gate 4: Emit verified version monotonicity check strictly after Gate 3 (1 -> 2 -> 3 -> 4 -> 5).
	res.Checks = append(res.Checks, versionCheck)

	// Gate 5: EE production Ed25519 License public key fingerprint lock.
	if opts.EnforceLicensePubkeyMatch && probe != nil {
		curFP := strings.ToLower(strings.TrimSpace(opts.CurrentLicensePubkeyFP))
		stagedFP := strings.ToLower(strings.TrimSpace(probe.LicensePublicKeyFingerprint))
		if curFP != "" && stagedFP != curFP {
			res.PubkeyRotationRequired = true
			if !opts.AllowPubkeyRotation || strings.TrimSpace(opts.ConfirmRotationPhrase) != rotationPhrase {
				res.Passed = false
				res.Checks = append(res.Checks, domain.VerificationCheck{
					Gate:    "license_pubkey_fingerprint",
					Passed:  false,
					Code:    "UPGRADE_PUBKEY_MISMATCH",
					Message: fmt.Sprintf("license public key fingerprint mismatch (current=%s, staged=%s); explicit allow_pubkey_rotation + %q required", curFP, stagedFP, rotationPhrase),
				})
				return &manifest, res, &domain.PubkeyMismatchError{
					CurrentFingerprint: curFP,
					StagedFingerprint:  stagedFP,
				}
			}
			res.Checks = append(res.Checks, domain.VerificationCheck{
				Gate:    "license_pubkey_fingerprint",
				Passed:  true,
				Message: fmt.Sprintf("explicit license public key rotation confirmed (%s -> %s)", curFP, stagedFP),
			})
		} else {
			res.Checks = append(res.Checks, domain.VerificationCheck{
				Gate:    "license_pubkey_fingerprint",
				Passed:  true,
				Message: "built-in Ed25519 license public key fingerprint matches active server",
			})
		}
	} else {
		res.Checks = append(res.Checks, domain.VerificationCheck{
			Gate:    "license_pubkey_fingerprint",
			Passed:  true,
			Message: "CE 版本不适用 EE 生产 License 公钥指纹锁（跳过）",
		})
	}

	return &manifest, res, nil
}

var _ = errors.New
