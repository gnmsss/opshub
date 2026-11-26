package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nodeapp "opshub/internal/modules/node/app"
	nodeinfra "opshub/internal/modules/node/infra"
	setuphttp "opshub/internal/modules/setup/http"
	"opshub/internal/server"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func writeSelfSignedKeyPair(t *testing.T, dir string) (certPath, keyPath string, leaf *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, leaf
}

func makeTestCAManager(t *testing.T) *nodeapp.CAManager {
	t.Helper()
	dir := t.TempDir()
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "opshub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	caMgr, err := nodeapp.InitCAManager(context.Background(), nodeinfra.NewStoreAdapter(st, box), "default")
	if err != nil {
		t.Fatal(err)
	}
	return caMgr
}

// [BUG-V21-01] Verifies custom TLS keypair mode succeeds real HTTPS handshakes in BOTH
// Setup Mode (activeCA == nil) and Normal Mode after hot-swapping activeCA & handler,
// instead of failing with `tls: no certificates configured`.
func TestCustomTLSConfigHandshakeSetupAndNormalModeWithDynamicCA(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, leaf := writeSelfSignedKeyPair(t, dir)

	// Invalid keypair path must fail eagerly before starting the listener.
	var emptyCA atomic.Pointer[nodeapp.CAManager]
	if _, err := loadCustomTLSConfig(filepath.Join(dir, "missing.crt"), keyPath, &emptyCA); err == nil {
		t.Fatalf("expected loadCustomTLSConfig to fail eagerly on missing cert file")
	}

	var activeCA atomic.Pointer[nodeapp.CAManager]
	tlsCfg, err := loadCustomTLSConfig(certPath, keyPath, &activeCA)
	if err != nil {
		t.Fatalf("loadCustomTLSConfig: %v", err)
	}

	setupMux := http.NewServeMux()
	setupMux.HandleFunc("/api/public/bootstrap", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"setup_required":true}`))
	})
	swappable := setuphttp.NewSwappableHandler(setupMux)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:   swappable,
		Protocols: server.Protocols(),
		TLSConfig: tlsCfg,
	}
	go func() {
		_ = srv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	newClient := func() *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    roots,
				},
			},
		}
	}

	url := "https://" + ln.Addr().String() + "/api/public/bootstrap"

	// Phase 1: Setup Mode (activeCA == nil)
	resp, err := newClient().Get(url)
	if err != nil {
		t.Fatalf("Phase 1 Setup Mode HTTPS handshake failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"setup_required":true`) {
		t.Fatalf("Phase 1 unexpected response: status=%d body=%s", resp.StatusCode, string(body))
	}

	// Phase 2: Transition to Normal Mode with live Agent mTLS CAManager hot-swapped into activeCA
	caMgr := makeTestCAManager(t)
	activeCA.Store(caMgr)
	normalMux := http.NewServeMux()
	normalMux.HandleFunc("/api/public/bootstrap", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"setup_required":false}`))
	})
	swappable.Swap(normalMux)

	// Confirm GetConfigForClient preserves both Certificates AND dynamic ClientCAs.
	dynCfg, err := tlsCfg.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil || dynCfg == nil {
		t.Fatalf("GetConfigForClient failed after activeCA set: cfg=%v err=%v", dynCfg, err)
	}
	if len(dynCfg.Certificates) != 1 || dynCfg.ClientCAs == nil || dynCfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("expected 1 cert + dynamic ClientCAs, got certs=%d clientCAs=%v auth=%v",
			len(dynCfg.Certificates), dynCfg.ClientCAs != nil, dynCfg.ClientAuth)
	}

	// Fresh TLS handshake must succeed against Normal Mode handler!
	resp2, err := newClient().Get(url)
	if err != nil {
		t.Fatalf("Phase 2 Normal Mode HTTPS handshake failed after activeCA update: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(body2), `"setup_required":false`) {
		t.Fatalf("Phase 2 unexpected response: status=%d body=%s", resp2.StatusCode, string(body2))
	}
}

// [BUG-V21-01] Verifies attachDynamicClientCAs preserves autocert-style GetCertificate
// callbacks both before and after activeCA is populated.
func TestAttachDynamicClientCAsPreservesAutocertGetCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, leaf := writeSelfSignedKeyPair(t, dir)
	kp, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	var getCertCalls atomic.Int32
	var activeCA atomic.Pointer[nodeapp.CAManager]
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			getCertCalls.Add(1)
			return &kp, nil
		},
	}
	tlsCfg := attachDynamicClientCAs(base, &activeCA)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
		TLSConfig: tlsCfg,
	}
	go func() {
		_ = srv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		},
	}
	url := "https://" + ln.Addr().String() + "/ping"

	// Before activeCA is set
	resp, err := client.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("autocert-style handshake before activeCA failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// After activeCA is set
	activeCA.Store(makeTestCAManager(t))
	resp2, err := client.Get(url)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("autocert-style handshake after activeCA failed: resp=%v err=%v", resp2, err)
	}
	_ = resp2.Body.Close()

	if getCertCalls.Load() < 2 {
		t.Fatalf("expected GetCertificate to be invoked on both handshakes, got %d", getCertCalls.Load())
	}
}
