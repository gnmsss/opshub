package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"opshub/internal/app"
	"opshub/internal/common/version"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
)

// VersionInfo is the structured JSON contract for `opshub-server version --json`.
type VersionInfo struct {
	Version                     string `json:"version"`
	Commit                      string `json:"commit"`
	Edition                     string `json:"edition"`
	OS                          string `json:"os"`
	Arch                        string `json:"arch"`
	LicensePublicKeyFingerprint string `json:"license_public_key_fingerprint"`
}

func currentVersionInfo() VersionInfo {
	pub := entitlementdomain.DefaultLicensePublicKey()
	sum := sha256.Sum256(pub)
	return VersionInfo{
		Version:                     version.Version,
		Commit:                      version.Commit,
		Edition:                     app.BuildEdition,
		OS:                          runtime.GOOS,
		Arch:                        runtime.GOARCH,
		LicensePublicKeyFingerprint: hex.EncodeToString(sum[:]),
	}
}

func runVersion(args []string, out io.Writer) error {
	if out == nil {
		out = os.Stdout
	}
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "output structured JSON version metadata")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*asJSON {
		_, err := fmt.Fprintln(out, version.Version, version.Commit)
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(currentVersionInfo())
}
