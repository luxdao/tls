// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestStakingCompatAndNonP256Certs(t *testing.T) {
	// 1. Existing staking cert workflow stays 100% compatible with lux.network/node.
	cert, err := NewTLSCert()
	if err != nil {
		t.Fatalf("NewTLSCert: %v", err)
	}
	parsed, err := ParseCertificate(cert.Leaf.Raw)
	if err != nil {
		t.Fatalf("ParseCertificate (legacy staking): %v", err)
	}
	msg := []byte("lux-staking-compat-message")
	digest := sha256.Sum256(msg)
	sig, err := cert.PrivateKey.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("sign legacy staking: %v", err)
	}
	if err := CheckSignature(parsed, msg, sig); err != nil {
		t.Fatalf("CheckSignature (legacy staking): %v", err)
	}
	if err := cert.Leaf.CheckSignature(cert.Leaf.SignatureAlgorithm, msg, sig); err != nil {
		t.Fatalf("x509 CheckSignature (legacy staking): %v", err)
	}

	// Deterministic staking keygen round-trip.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c1, k1, err := NewCertAndKeyBytesFromKey(key)
	if err != nil {
		t.Fatalf("NewCertAndKeyBytesFromKey #1: %v", err)
	}
	c2, k2, err := NewCertAndKeyBytesFromKey(key)
	if err != nil {
		t.Fatalf("NewCertAndKeyBytesFromKey #2: %v", err)
	}
	if string(k1) != string(k2) {
		t.Fatal("NewCertAndKeyBytesFromKey returned different key PEM")
	}
	loaded1, err := LoadTLSCertFromBytes(k1, c1)
	if err != nil {
		t.Fatalf("LoadTLSCertFromBytes #1: %v", err)
	}
	loaded2, err := LoadTLSCertFromBytes(k2, c2)
	if err != nil {
		t.Fatalf("LoadTLSCertFromBytes #2: %v", err)
	}
	if string(loaded1.Leaf.RawTBSCertificate) != string(loaded2.Leaf.RawTBSCertificate) {
		t.Fatal("NewCertAndKeyBytesFromKey TBS certificate is not deterministic")
	}

	// InitNodeStakingKeyPair file write + load.
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "staker.key")
	certPath := filepath.Join(tmpDir, "staker.crt")
	if err := InitNodeStakingKeyPair(keyPath, certPath); err != nil {
		t.Fatalf("InitNodeStakingKeyPair: %v", err)
	}
	if _, err := LoadTLSCertFromFiles(keyPath, certPath); err != nil {
		t.Fatalf("LoadTLSCertFromFiles: %v", err)
	}

	// 2. New Ed25519 cert passes ParseCertificate, CheckSignature, and VerifyNoP256.
	edCert, err := NewEd25519TLSCert()
	if err != nil {
		t.Fatalf("NewEd25519TLSCert: %v", err)
	}
	if err := VerifyNoP256(edCert.Leaf); err != nil {
		t.Fatalf("VerifyNoP256(ed25519): %v", err)
	}
	parsedEd, err := ParseCertificate(edCert.Leaf.Raw)
	if err != nil {
		t.Fatalf("ParseCertificate(ed25519): %v", err)
	}
	edSig := ed25519.Sign(edCert.PrivateKey.(ed25519.PrivateKey), msg)
	if err := CheckSignature(parsedEd, msg, edSig); err != nil {
		t.Fatalf("CheckSignature(ed25519): %v", err)
	}

	// 3. New P-384 cert passes ParseCertificate, CheckSignature, and VerifyNoP256.
	p384Cert, err := NewP384TLSCert()
	if err != nil {
		t.Fatalf("NewP384TLSCert: %v", err)
	}
	if err := VerifyNoP256(p384Cert.Leaf); err != nil {
		t.Fatalf("VerifyNoP256(p384): %v", err)
	}
	parsed384, err := ParseCertificate(p384Cert.Leaf.Raw)
	if err != nil {
		t.Fatalf("ParseCertificate(p384): %v", err)
	}
	digest384 := sha512.Sum384(msg)
	sig384, err := ecdsa.SignASN1(rand.Reader, p384Cert.PrivateKey.(*ecdsa.PrivateKey), digest384[:])
	if err != nil {
		t.Fatalf("sign p384: %v", err)
	}
	if err := CheckSignature(parsed384, msg, sig384); err != nil {
		t.Fatalf("CheckSignature(p384): %v", err)
	}
}

func TestPQCurvesAndZeroP256Policy(t *testing.T) {
	strict := StrictPQCurves()
	if len(strict) != 2 || strict[0] != ctls.X25519MLKEM768 || strict[1] != ctls.SecP384r1MLKEM1024 {
		t.Fatalf("unexpected StrictPQCurves: %v", strict)
	}
	edge := PublicEdgeCurves()
	if len(edge) != 4 || edge[0] != ctls.X25519MLKEM768 || edge[1] != ctls.SecP384r1MLKEM1024 ||
		edge[2] != ctls.X25519 || edge[3] != ctls.CurveP384 {
		t.Fatalf("unexpected PublicEdgeCurves: %v", edge)
	}
	for _, c := range append(strict, edge...) {
		if err := VerifyCurveNoP256(c); err != nil {
			t.Fatalf("curve %v rejected unexpectedly: %v", c, err)
		}
	}
	if err := VerifyCurveNoP256(ctls.CurveP256); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden for CurveP256, got %v", err)
	}
	if err := VerifyCurveNoP256(ctls.SecP256r1MLKEM768); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden for SecP256r1MLKEM768, got %v", err)
	}

	legacyP256, err := NewTLSCert()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNoP256(legacyP256.Leaf); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected VerifyNoP256 to reject P-256 cert, got %v", err)
	}
	if err := VerifyNoP256Key(legacyP256.PrivateKey); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected VerifyNoP256Key to reject P-256 key, got %v", err)
	}
	if err := VerifyPeerChainNoP256(legacyP256.Certificate, nil); !errors.Is(err, ErrP256Forbidden) {
		t.Fatalf("expected VerifyPeerChainNoP256 to reject P-256 chain, got %v", err)
	}
	if err := VerifyNoP256(nil); !errors.Is(err, ErrNilCertificate) {
		t.Fatalf("expected ErrNilCertificate, got %v", err)
	}
	if err := VerifyPeerChainNoP256(nil, nil); !errors.Is(err, ErrNoPeerCertificates) {
		t.Fatalf("expected ErrNoPeerCertificates, got %v", err)
	}
}

func makeLoopbackCert(t *testing.T, useP256 bool) (ctls.Certificate, *x509.CertPool) {
	t.Helper()
	var (
		pub    crypto.PublicKey
		signer crypto.Signer
	)
	if useP256 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, signer = k.Public(), k
	} else {
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, signer = p, k
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	loaded, err := LoadTLSCertFromBytes(keyPEM, certPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return *loaded, pool
}

func TestLoopbackPQTLSHandshakeAndP256Rejection(t *testing.T) {
	srvCert, caPool := makeLoopbackCert(t, false)
	srvCfg := ServerConfig(
		WithCertificates(srvCert),
		WithClientCAs(caPool),
		WithRequireClientCert(),
	)
	ln, err := ctls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.(*ctls.Conn).Handshake()
			}(conn)
		}
	}()

	// 1. Default strict PQ mTLS negotiates TLS 1.3 + X25519MLKEM768.
	cliCfg := ClientConfig(
		WithCertificates(srvCert),
		WithRootCAs(caPool),
		WithServerName("localhost"),
	)
	conn, err := ctls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("PQ mTLS dial failed: %v", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if state.Version != ctls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %x", state.Version)
	}
	if state.CurveID != ctls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768, got %s", state.CurveID)
	}

	// 2. P-256-only client key exchange is rejected.
	p256CurveClient := &ctls.Config{
		MinVersion:       ctls.VersionTLS13,
		Certificates:     []ctls.Certificate{srvCert},
		RootCAs:          caPool,
		ServerName:       "localhost",
		CurvePreferences: []ctls.CurveID{ctls.CurveP256},
	}
	if c, dErr := ctls.Dial("tcp", ln.Addr().String(), p256CurveClient); dErr == nil {
		_ = c.Close()
		t.Fatal("expected server to reject P-256-only key exchange")
	}

	// 3. ClientConfig rejects server presenting a P-256 certificate.
	p256SrvCert, p256Pool := makeLoopbackCert(t, true)
	p256Ln, err := ctls.Listen("tcp", "127.0.0.1:0", &ctls.Config{
		MinVersion:       ctls.VersionTLS13,
		Certificates:     []ctls.Certificate{p256SrvCert},
		CurvePreferences: []ctls.CurveID{ctls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p256Ln.Close() })
	go func() {
		for {
			c, aErr := p256Ln.Accept()
			if aErr != nil {
				return
			}
			go func(cc net.Conn) {
				defer func() { _ = cc.Close() }()
				_ = cc.(*ctls.Conn).Handshake()
			}(c)
		}
	}()

	hardenedCli := ClientConfig(
		WithRootCAs(p256Pool),
		WithServerName("localhost"),
	)
	if c, dErr := ctls.Dial("tcp", p256Ln.Addr().String(), hardenedCli); dErr == nil {
		_ = c.Close()
		t.Fatal("expected ClientConfig to reject P-256 server cert")
	} else if !errors.Is(dErr, ErrP256Forbidden) {
		t.Fatalf("expected ErrP256Forbidden, got %v", dErr)
	}
}
