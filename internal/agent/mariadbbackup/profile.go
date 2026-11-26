// Package mariadbbackup holds the scope and local trust checks for manually
// provisioned MariaDB backups. It is not reachable from Agent RPCs.
package mariadbbackup

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
)

type Status string

const (
	Ready             Status = "local_preflight_ok"
	ProfileRejected   Status = "local_profile_rejected"
	BinaryUnverified  Status = "local_binary_unverified"
	RootRejected      Status = "local_archive_root_rejected"
	SourcePinRequired Status = "local_backup_source_pin_required"
	VendorUnqualified Status = "local_backup_vendor_build_unqualified"
	SourcePinRejected Status = "local_backup_source_pin_rejected"
	Unsupported       Status = "unsupported_platform"
)

const maxProfileBytes = 4096

type profile struct {
	version     int
	binary      string
	binaryHash  [sha256.Size]byte
	endpoint    netip.AddrPort
	database    string
	username    string
	tlsCA       string
	serverLeaf  string
	serverHash  [sha256.Size]byte
	archiveRoot string
}

var component = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var dbName = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// Only canonical absolute paths, with a bounded count/size of components.
// Dot-prefixed components are permitted, explicit traversal isn't.
func pathParts(s string) ([]string, bool) {
	if len(s) < 2 || len(s) > 1024 || !path.IsAbs(s) || path.Clean(s) != s {
		return nil, false
	}
	parts := strings.Split(s[1:], "/")
	if len(parts) > 12 {
		return nil, false
	}
	for _, p := range parts {
		if p == "." || p == ".." || !component.MatchString(p) {
			return nil, false
		}
	}
	return parts, true
}

func parseProfile(raw []byte) (profile, bool) {
	var p profile
	if len(raw) == 0 || len(raw) > maxProfileBytes {
		return p, false
	}
	text, lf := strings.CutSuffix(string(raw), "\n")
	parts := strings.Split(text, "\n")
	if !lf {
		return p, false
	}
	switch {
	case len(parts) == 6 && parts[0] == "opshub-mariadb-manual-v1":
		p.version = 1
	case len(parts) == 8 && parts[0] == "opshub-mariadb-manual-v2":
		p.version = 2
	case len(parts) == 10 && parts[0] == "opshub-mariadb-manual-v3":
		p.version = 3
	default:
		return p, false
	}
	values := [5]string{}
	for i, key := range [...]string{"binary=", "sha256=", "port=", "database=", "archive_dir="} {
		value, ok := strings.CutPrefix(parts[i+1], key)
		if !ok || value == "" {
			return p, false
		}
		values[i] = value
	}
	p.binary, p.archiveRoot, p.database = values[0], values[4], values[3]
	if _, ok := pathParts(p.binary); !ok || path.Base(p.binary) != "mariadb-dump" {
		return profile{}, false
	}
	if _, ok := pathParts(p.archiveRoot); !ok || !dbName.MatchString(p.database) {
		return profile{}, false
	}
	if len(values[1]) != hex.EncodedLen(len(p.binaryHash)) {
		return profile{}, false
	}
	if n, err := hex.Decode(p.binaryHash[:], []byte(values[1])); err != nil || n != len(p.binaryHash) ||
		p.binaryHash == ([sha256.Size]byte{}) || hex.EncodeToString(p.binaryHash[:]) != values[1] {
		return profile{}, false
	}
	port, err := strconv.ParseUint(values[2], 10, 16)
	if err != nil || port < 1024 || strconv.FormatUint(port, 10) != values[2] {
		return profile{}, false
	}
	if p.version >= 2 {
		user, u := strings.CutPrefix(parts[6], "username=")
		ca, c := strings.CutPrefix(parts[7], "tls_ca=")
		if _, valid := pathParts(ca); !u || !c || !valid ||
			!dbName.MatchString(user) || strings.EqualFold(user, "root") {
			return profile{}, false
		}
		switch strings.ToLower(p.database) {
		case "mysql", "information_schema", "performance_schema", "sys":
			return profile{}, false
		}
		p.username, p.tlsCA = user, ca
	}
	if p.version == 3 {
		leaf, leafOK := strings.CutPrefix(parts[8], "tls_server_leaf=")
		pin, pinOK := strings.CutPrefix(parts[9], "tls_server_der_sha256=")
		if _, ok := pathParts(leaf); !leafOK || !pinOK || !ok || leaf == p.tlsCA ||
			!sha256LowerHex.MatchString(pin) || strings.Trim(pin, "0") == "" {
			return profile{}, false
		}
		p.serverLeaf = leaf
		_, _ = hex.Decode(p.serverHash[:], []byte(pin))
	}
	p.endpoint = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port))
	return p, true
}

func (p profile) receiptVersion() int {
	if p.version == 3 {
		return pinnedReceiptVersion
	}
	return receiptVersion
}
