package mariadbbackup

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	RestorePolicyRejected       Status = "local_restore_policy_rejected"
	RestoreSourceRejected       Status = "local_restore_source_scope_rejected"
	RestoreTLSRejected          Status = "local_restore_target_ca_rejected"
	RestoreTargetPinRejected    Status = "local_restore_target_identity_rejected"
	RestorePinnedInputsVerified Status = "local_restore_pinned_inputs_verified_offline"
	RestoreInputVerified        Status = "local_restore_inputs_verified_offline"
)

// RestoreAdmission is not an import authorization or runtime receipt.
// Both booleans remain false, including on verified local inputs.
const RestoreStageRejected Status = "local_restore_staging_rejected"
const RestoreSQLStagedOffline Status = "local_restore_sql_staged_offline"

type RestoreAdmission struct {
	Status          Status `json:"status"`
	StagedBytes     int64  `json:"staged_bytes,omitempty"`
	Archive         string `json:"archive,omitempty"`
	Bytes           int64  `json:"bytes,omitempty"`
	SourceFormat    string `json:"source_format,omitempty"`
	TargetConnected bool   `json:"target_connected"`
	RestoreExecuted bool   `json:"restore_executed"`
}

type restoreProfile struct {
	version                                        int
	serverLeaf                                     string
	serverHash                                     [sha256.Size]byte
	sourceScope, binary, database, username, tlsCA string
	binaryHash, caDERHash                          [sha256.Size]byte
	endpoint                                       netip.AddrPort
}

const qualifiedRestoreClientSHA256 = "4d503f10a39787291f70e6704d9ded7fbdcfd757c8e70c0ea530e63e1d4161b4"

const sourceNamedV1 = "mariadb_source_named_v1"

func parseRestoreProfile(raw []byte) (restoreProfile, bool) {
	if len(raw) == 0 || len(raw) > maxProfileBytes {
		return restoreProfile{}, false
	}
	text, lf := strings.CutSuffix(string(raw), "\n")
	lines := strings.Split(text, "\n")
	version := 0
	switch {
	case lf && len(lines) == 9 && lines[0] == "opshub-mariadb-restore-admission-v1":
		version = 1
	case lf && len(lines) == 11 && lines[0] == "opshub-mariadb-restore-admission-v2":
		version = 2
	default:
		return restoreProfile{}, false
	}
	var values [8]string
	for i, key := range [...]string{"source_scope=", "binary=", "binary_sha256=", "port=", "database=", "username=", "tls_ca=", "tls_ca_der_sha256="} {
		value, ok := strings.CutPrefix(lines[i+1], key)
		if !ok || value == "" {
			return restoreProfile{}, false
		}
		values[i] = value
	}
	p := restoreProfile{version: version, sourceScope: values[0], binary: values[1], database: values[4],
		username: values[5], tlsCA: values[6]}
	for _, value := range []string{p.sourceScope, values[2], values[7]} {
		if !sha256LowerHex.MatchString(value) || strings.Trim(value, "0") == "" {
			return restoreProfile{}, false
		}
	}
	_, _ = hex.Decode(p.binaryHash[:], []byte(values[2]))
	_, _ = hex.Decode(p.caDERHash[:], []byte(values[7]))
	if _, ok := pathParts(p.binary); !ok || path.Base(p.binary) != "mariadb" {
		return restoreProfile{}, false
	}
	if _, ok := pathParts(p.tlsCA); !ok || !dbName.MatchString(p.database) ||
		!dbName.MatchString(p.username) || strings.EqualFold(p.username, "root") {
		return restoreProfile{}, false
	}
	port, err := strconv.ParseUint(values[3], 10, 16)
	if err != nil || port < 1024 || strconv.FormatUint(port, 10) != values[3] {
		return restoreProfile{}, false
	}
	if version == 2 {
		leaf, leafOK := strings.CutPrefix(lines[9], "tls_server_leaf=")
		hash, hashOK := strings.CutPrefix(lines[10], "tls_server_der_sha256=")
		if _, pathOK := pathParts(leaf); !leafOK || !hashOK || !pathOK || leaf == p.tlsCA ||
			!sha256LowerHex.MatchString(hash) || strings.Trim(hash, "0") == "" {
			return restoreProfile{}, false
		}
		p.serverLeaf = leaf
		_, _ = hex.Decode(p.serverHash[:], []byte(hash))
	}
	p.endpoint = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port))
	return p, true
}

// Both receipt versions describe a source-named --databases dump, with CREATE DATABASE and USE.
// A separately provisioned instance must use that exact schema name. Different
// declared port/account/CA are admission conditions, not observed isolation.
func restorePolicyMatchesSource(p restoreProfile, source profile) bool {
	versionsMatch := p.version == 1 && source.version == 2 ||
		p.version == 2 && source.version == 3 && p.serverLeaf != "" && source.serverLeaf != "" &&
			p.serverHash != ([sha256.Size]byte{}) && source.serverHash != ([sha256.Size]byte{}) &&
			p.serverLeaf != source.serverLeaf && p.serverHash != source.serverHash
	return versionsMatch && source.username != "" && source.tlsCA != "" && p.database == source.database &&
		p.endpoint.Addr() == source.endpoint.Addr() && p.endpoint.Port() != source.endpoint.Port() &&
		!strings.EqualFold(p.username, source.username) && p.tlsCA != source.tlsCA
}

func restoreClientQualified(p restoreProfile, operatingSystem, architecture string) bool {
	return p.version == 1 || p.version == 2 && operatingSystem == "linux" && architecture == "amd64" &&
		hex.EncodeToString(p.binaryHash[:]) == qualifiedRestoreClientSHA256
}

func pinnedRestoreIdentitiesIndependent(sourceCA, targetCA [sha256.Size]byte, source, target sourceTLSIdentity, now time.Time) bool {
	if !source.explicitServerAuth || !target.explicitServerAuth || !now.Before(source.until) || !now.Before(target.until) {
		return false
	}
	keys := [...][sha256.Size]byte{sourceCA, targetCA, source.key, target.key}
	for i, k := range keys {
		if k == ([sha256.Size]byte{}) {
			return false
		}
		for _, earlier := range keys[:i] {
			if k == earlier {
				return false
			}
		}
	}
	return true
}
