// Copyright (C) 2019-2025, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
)

var (
	ErrUnsupportedAlgorithm       = errors.New("tls: cannot verify signature: unsupported algorithm")
	ErrECDSAVerificationFailure   = errors.New("tls: ECDSA verification failure")
	ErrEd25519VerificationFailure = errors.New("tls: Ed25519 verification failure")
)

// CheckSignature verifies that the signature is a valid signature over signed
// from the certificate.
//
// Ref: https://github.com/golang/go/blob/go1.19.12/src/crypto/x509/x509.go#L793-L797
// Ref: https://github.com/golang/go/blob/go1.19.12/src/crypto/x509/x509.go#L816-L879
func CheckSignature(cert *Certificate, msg []byte, signature []byte) error {
	switch pub := cert.PublicKey.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, msg, signature) {
			return ErrEd25519VerificationFailure
		}
		return nil
	case *rsa.PublicKey:
		hasher := crypto.SHA256.New()
		if _, err := hasher.Write(msg); err != nil {
			return err
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, hasher.Sum(nil), signature)
	case *ecdsa.PublicKey:
		hashAlg := crypto.SHA256
		switch pub.Curve {
		case elliptic.P384():
			hashAlg = crypto.SHA384
		case elliptic.P521():
			hashAlg = crypto.SHA512
		}
		hasher := hashAlg.New()
		if _, err := hasher.Write(msg); err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(pub, hasher.Sum(nil), signature) {
			return ErrECDSAVerificationFailure
		}
		return nil
	default:
		return ErrUnsupportedAlgorithm
	}
}
