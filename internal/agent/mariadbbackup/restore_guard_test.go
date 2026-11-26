package mariadbbackup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type inertRestoreSession struct {
	response       *strings.Reader
	writes         [][]byte
	afterGuard     func()
	failAfterGuard bool
}

func (s *inertRestoreSession) WriteInput(_ context.Context, b []byte) (int, error) {
	s.writes = append(s.writes, bytes.Clone(b))
	if s.failAfterGuard && len(s.writes) > 1 {
		return 1, errors.New("synthetic interrupted SQL delivery")
	}
	return len(b), nil
}
func (s *inertRestoreSession) ReadGuardFrame(_ context.Context, max int) ([]byte, error) {
	// The synthetic adapter's reader is scoped to a complete statement
	// frame (not the lifetime stdout stream); deliberately collect chunks.
	var result []byte
	var chunk [7]byte
	for len(result) <= max {
		n, err := s.response.Read(chunk[:])
		result = append(result, chunk[:n]...)
		if err == io.EOF {
			if s.afterGuard != nil {
				s.afterGuard()
			}
			return result, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("oversize synthetic frame")
}

func TestMariaDBRestoreGuardWithholdsStagedInput(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	const data = "inert fixture SQL bytes"
	for _, tc := range []struct {
		reply        string
		fail, cancel bool
		want         restoreGuardOutcome
		dataSent     bool
	}{
		{nonce + "\n", false, false, restoreGuardInputSentUnverified, true},
		{"denied\n", false, false, restoreGuardDenied, false},
		{strings.Repeat("a", 32) + "\n", false, false, restoreGuardDenied, false},
		{nonce, false, false, restoreGuardDenied, false},
		{nonce + "\nsecond row\n", false, false, restoreGuardDenied, false},
		{strings.Repeat("x", 128) + "\n", false, false, restoreGuardDenied, false},
		{nonce + "\n", false, true, restoreGuardDenied, false},
		{nonce + "\n", true, false, restoreGuardWriteUnknown, true},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		s := &inertRestoreSession{response: strings.NewReader(tc.reply), failAfterGuard: tc.fail}
		if tc.cancel {
			s.afterGuard = cancel
		}
		got := handoffAfterRestoreGuard(ctx, s, strings.NewReader(data), int64(len(data)), "fixture_db", "fixture_user", nonce)
		cancel()
		if got != tc.want || len(s.writes) < 1 || bytes.Contains(s.writes[0], []byte(data)) || !bytes.Contains(s.writes[0], []byte(nonce)) {
			t.Fatal("guard result or prelude violated")
		}
		if tc.dataSent != (len(s.writes) == 2) || tc.dataSent && !bytes.Equal(s.writes[1], []byte(data)) {
			t.Fatal("guard did not control exact staged bytes")
		}
	}
}
