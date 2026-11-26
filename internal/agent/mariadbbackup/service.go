package mariadbbackup

import "encoding/binary"

const ServiceContextRejected Status = "local_service_context_rejected"

const (
	serviceProfile        = "/etc/opshub-mariadb-backup/profile.conf"
	serviceArchives       = "/var/lib/opshub-mariadb-backup"
	serviceUnit           = "opshub-mariadb-backup.service"
	serviceCredentials    = "/run/credentials/" + serviceUnit
	serviceCredentialName = "mariadb_password"
)

func fileCorePattern(raw []byte) bool {
	// On Linux the core-size limit cannot alone be relied upon when core
	// data is passed to a host pipe or socket handler.
	return len(raw) > 0 && len(raw) < 512 && raw[0] != '|' && raw[0] != '@'
}

// The system manager may grant a named UID ACL from uid 0 or use a
// service-owned mode-only entry. Accept only the minimal shared ACL, never
// a supplementary group or world read grant. Linux's ACL xattr wire format
// is little endian, version 2, followed by fixed-size entries.
func serviceUIDACL(raw []byte, uid uint32, perm uint16) bool {
	if uid == 0 || len(raw) != 4+5*8 || binary.LittleEndian.Uint32(raw[:4]) != 2 {
		return false
	}
	const noID = ^uint32(0)
	want := [...]struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, perm, noID}, // ACL_USER_OBJ
		{0x02, perm, uid},  // ACL_USER
		{0x04, 0, noID},    // ACL_GROUP_OBJ
		{0x10, perm, noID}, // ACL_MASK
		{0x20, 0, noID},    // ACL_OTHER
	}
	for i, e := range want {
		p := raw[4+i*8:]
		if binary.LittleEndian.Uint16(p[:2]) != e.tag || binary.LittleEndian.Uint16(p[2:4]) != e.perm ||
			binary.LittleEndian.Uint32(p[4:8]) != e.id {
			return false
		}
	}
	return true
}
