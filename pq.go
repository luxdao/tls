// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package tls

import (
	ctls "crypto/tls"
	"crypto/x509"
)

// StrictPQCurves returns the strict post-quantum hybrid key exchange groups
// for internal validator and service mTLS. It never includes NIST P-256.
func StrictPQCurves() []ctls.CurveID {
	return []ctls.CurveID{
		ctls.X25519MLKEM768,
		ctls.SecP384r1MLKEM1024,
	}
}

// PublicEdgeCurves returns the post-quantum-first key exchange groups for
// public endpoints that require fallback compatibility with classical clients.
// It leads with PQ hybrids and never includes NIST P-256.
func PublicEdgeCurves() []ctls.CurveID {
	return []ctls.CurveID{
		ctls.X25519MLKEM768,
		ctls.SecP384r1MLKEM1024,
		ctls.X25519,
		ctls.CurveP384,
	}
}

// ConfigOption customizes a *crypto/tls.Config built by ServerConfig or ClientConfig.
type ConfigOption func(*ctls.Config)

// WithPublicEdge selects PublicEdgeCurves instead of StrictPQCurves.
func WithPublicEdge() ConfigOption {
	return func(c *ctls.Config) {
		c.CurvePreferences = PublicEdgeCurves()
	}
}

// WithStrictPQ explicitly selects StrictPQCurves (X25519MLKEM768 and SecP384r1MLKEM1024).
func WithStrictPQ() ConfigOption {
	return func(c *ctls.Config) {
		c.CurvePreferences = StrictPQCurves()
	}
}

// WithCertificates attaches one or more TLS certificates.
func WithCertificates(certs ...ctls.Certificate) ConfigOption {
	return func(c *ctls.Config) {
		c.Certificates = append(c.Certificates, certs...)
	}
}

// WithNextProtos configures ALPN protocols.
func WithNextProtos(protos ...string) ConfigOption {
	return func(c *ctls.Config) {
		c.NextProtos = append([]string(nil), protos...)
	}
}

// WithRootCAs configures the root CA pool for server verification.
func WithRootCAs(pool *x509.CertPool) ConfigOption {
	return func(c *ctls.Config) {
		c.RootCAs = pool
	}
}

// WithClientCAs configures the client CA pool for mTLS verification.
func WithClientCAs(pool *x509.CertPool) ConfigOption {
	return func(c *ctls.Config) {
		c.ClientCAs = pool
	}
}

// WithClientAuth sets the server's client certificate policy.
func WithClientAuth(auth ctls.ClientAuthType) ConfigOption {
	return func(c *ctls.Config) {
		c.ClientAuth = auth
	}
}

// WithRequireClientCert enables strict mutual TLS (RequireAndVerifyClientCert).
func WithRequireClientCert() ConfigOption {
	return WithClientAuth(ctls.RequireAndVerifyClientCert)
}

// WithServerName sets the expected SNI / certificate hostname on a client config.
func WithServerName(name string) ConfigOption {
	return func(c *ctls.Config) {
		c.ServerName = name
	}
}

// ServerConfig returns a hardened TLS 1.3 server configuration leading with
// StrictPQCurves and enforcing fail-closed zero-P256 peer verification.
func ServerConfig(opts ...ConfigOption) *ctls.Config {
	cfg := &ctls.Config{
		MinVersion:            ctls.VersionTLS13,
		CurvePreferences:      StrictPQCurves(),
		NextProtos:            []string{"h2", "http/1.1"},
		VerifyPeerCertificate: VerifyPeerChainNoP256,
		VerifyConnection:      verifyConnectionNoP256,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	enforceHardenedInvariants(cfg)
	return cfg
}

// ClientConfig returns a hardened TLS 1.3 client configuration leading with
// StrictPQCurves and enforcing fail-closed zero-P256 peer verification.
func ClientConfig(opts ...ConfigOption) *ctls.Config {
	cfg := &ctls.Config{
		MinVersion:            ctls.VersionTLS13,
		CurvePreferences:      StrictPQCurves(),
		NextProtos:            []string{"h2", "http/1.1"},
		VerifyPeerCertificate: VerifyPeerChainNoP256,
		VerifyConnection:      verifyConnectionNoP256,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	enforceHardenedInvariants(cfg)
	return cfg
}

func enforceHardenedInvariants(cfg *ctls.Config) {
	if cfg.MinVersion < ctls.VersionTLS13 {
		cfg.MinVersion = ctls.VersionTLS13
	}
	filtered := make([]ctls.CurveID, 0, len(cfg.CurvePreferences))
	for _, curve := range cfg.CurvePreferences {
		if VerifyCurveNoP256(curve) == nil {
			filtered = append(filtered, curve)
		}
	}
	if len(filtered) == 0 {
		filtered = StrictPQCurves()
	}
	cfg.CurvePreferences = filtered
	if cfg.VerifyPeerCertificate == nil {
		cfg.VerifyPeerCertificate = VerifyPeerChainNoP256
	}
	if cfg.VerifyConnection == nil {
		cfg.VerifyConnection = verifyConnectionNoP256
	}
}

func verifyConnectionNoP256(cs ctls.ConnectionState) error {
	if err := VerifyCurveNoP256(cs.CurveID); err != nil {
		return err
	}
	for _, cert := range cs.PeerCertificates {
		if err := VerifyNoP256(cert); err != nil {
			return err
		}
	}
	for _, chain := range cs.VerifiedChains {
		for _, cert := range chain {
			if err := VerifyNoP256(cert); err != nil {
				return err
			}
		}
	}
	return nil
}
