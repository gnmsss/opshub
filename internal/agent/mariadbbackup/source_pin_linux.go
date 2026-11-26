package mariadbbackup

import (
	"crypto/sha256"
	"crypto/x509"
	"io"
	"os"
	"time"
)

func admitBackupSource(p profile) (*os.File, sourceTLSIdentity, Status) {
	ca, identity := openDatabaseCA(p.tlsCA)
	if ca == nil {
		return nil, sourceTLSIdentity{}, TLSCARejected
	}
	pin, ok := readProtectedLeaf(p.serverLeaf, identity.cert, p.serverHash, time.Now())
	if !ok {
		_ = ca.Close()
		return nil, sourceTLSIdentity{}, SourcePinRejected
	}
	return ca, pin, Ready
}

func readProtectedLeaf(name string, root *x509.Certificate, hash [sha256.Size]byte, now time.Time) (sourceTLSIdentity, bool) {
	leaf, st := openProtected(name, false, 0)
	if leaf == nil {
		return sourceTLSIdentity{}, false
	}
	defer leaf.Close()
	if st.Size < 1 || st.Size > maxCABytes {
		return sourceTLSIdentity{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(leaf, maxCABytes+1))
	if err != nil || int64(len(raw)) != st.Size || !stillSame(leaf, st) {
		return sourceTLSIdentity{}, false
	}
	return verifiedSourceLeaf(raw, root, hash, now)
}
