package mariadbbackup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestManualMariaDBReceiptCoversExactCompressedBytes(t *testing.T) {
	plain := "synthetic selected database marker"
	var sink bytes.Buffer
	r, err := capture(t.Context(), &sink, int64(len(plain)), 128, func(w io.Writer) error {
		_, err := io.WriteString(w, plain)
		return err
	})
	sum := sha256.Sum256(sink.Bytes())
	if err != nil || r.Bytes != int64(sink.Len()) || r.SHA256 != hex.EncodeToString(sum[:]) || r.Status != "" {
		t.Fatal("staged bytes not exactly covered by digest")
	}
	gz, err := gzip.NewReader(bytes.NewReader(sink.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(gz)
	gz.Close()
	if err != nil || string(b) != plain {
		t.Fatal("captured gzip changed input")
	}
}

type shortStage struct{}

func (shortStage) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestManualMariaDBNoReceiptForPartialCapture(t *testing.T) {
	for _, c := range []struct {
		name            string
		data            string
		raw, compressed int64
		fail, cancel    bool
		sink            io.Writer
	}{
		{"empty", "", 99, 99, false, false, new(bytes.Buffer)},
		{"native failed after writing", "partial output", 99, 99, true, false, new(bytes.Buffer)},
		{"raw limit", "four", 3, 99, false, false, new(bytes.Buffer)},
		{"compressed limit", "four", 4, 12, false, false, new(bytes.Buffer)},
		{"partial disk write", "four", 4, 99, false, false, shortStage{}},
		{"canceled after bytes", "four", 4, 99, false, true, new(bytes.Buffer)},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r, err := capture(ctx, c.sink, c.raw, c.compressed, func(w io.Writer) error {
				if _, err := io.Copy(w, strings.NewReader(c.data)); err != nil {
					return err
				}
				if c.cancel {
					cancel()
				}
				if c.fail {
					return errors.New("test failed native command; no output shown")
				}
				return nil
			})
			if r != (Receipt{}) || err == nil {
				t.Fatal("partial capture emitted evidence")
			}
		})
	}
}

func TestManualMariaDBWriteFailureStaysRejected(t *testing.T) {
	out := new(bytes.Buffer)
	r, err := capture(t.Context(), out, 5, 1024, func(w io.Writer) error {
		// A caller cannot hide a stream error by reporting a clean
		// completion after writing part of the data.
		_, _ = io.WriteString(w, "first")
		_, _ = io.WriteString(w, "second")
		return nil
	})
	if err == nil || r != (Receipt{}) {
		t.Fatal("partial stream grew false integrity evidence")
	}
}
