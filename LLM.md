# Lux TLS

## Overview
Go module: `lux.network/tls`

Post-quantum-first, zero-P256 TLS 1.3 configuration, certificate policy
enforcement, and Lux validator staking certificate utilities.

## Tech Stack
- **Language**: Go (1.27.1)

## Build & Run
```bash
go build ./...
go test -race -count=1 ./...
```

## Structure
```
tls/
  LICENSE
  LICENSING.md
  README.md
  asn1.go
  certificate.go
  go.mod
  go.sum
  parse.go
  policy.go
  pq.go
  tls.go
  tls_test.go
  verify.go
```

## Key Files
- `go.mod` -- Go module definition (`lux.network/tls`)
- `pq.go` -- Post-quantum TLS 1.3 curve profiles (`StrictPQCurves`, `PublicEdgeCurves`) and hardened `ServerConfig` / `ClientConfig`
- `policy.go` -- Fail-closed zero-P256 certificate, key, and peer-chain verification (`VerifyNoP256`, `VerifyPeerChainNoP256`)
- `tls.go`, `parse.go`, `verify.go` -- Validator staking certificate generation, ASN.1 parsing, and signature verification
