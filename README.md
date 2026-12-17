# lux.network/tls

Post-quantum-first TLS 1.3 configuration, fail-closed zero-P256 policy
enforcement, and staking certificate utilities for the Lux Network.

## Features

- **Post-Quantum TLS 1.3 defaults** (`StrictPQCurves`: `X25519MLKEM768`, `SecP384r1MLKEM1024`; `PublicEdgeCurves`: `X25519MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `CurveP384` — zero NIST P-256).
- **Fail-closed P-256 policy** (`VerifyNoP256`, `VerifyNoP256Key`, `VerifyCurveNoP256`, `VerifyPeerChainNoP256`) rejecting ECDSA/ECDH P-256 keys, certificates, and chains.
- **Non-P256 certificate helpers** (`NewEd25519TLSCert`, `NewP384TLSCert`) alongside backwards-compatible Lux validator staking certificate parsing and verification (`ParseCertificate`, `CheckSignature`, `InitNodeStakingKeyPair`).

## Usage

```go
import luxtls "lux.network/tls"

srvCfg := luxtls.ServerConfig(
    luxtls.WithCertificates(cert),
    luxtls.WithClientCAs(caPool),
    luxtls.WithRequireClientCert(),
)

cliCfg := luxtls.ClientConfig(
    luxtls.WithRootCAs(caPool),
    luxtls.WithServerName("api.lux.network"),
)
```

## License

See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md).
