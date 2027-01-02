# Choose an encryption backend

Choose the algorithm, key ownership and recovery plan together. This guide
covers the available backends and DCF's optional post-quantum cryptography
(PQC) policy; see [byte formats and usage](bytes-api.md) for individual APIs.

| Backend | Recommended use |
| --- | --- |
| [`AESGCMBackend`](bytes-api.md#local-aes-256-gcm) | Preferred local backend for NIST-aligned selection. Enforce the deployment-wide random nonce usage budget. |
| [`VaultTransitBackend`](vault.md) | Keys and operations belong in Vault. Provision and verify the `aes256-gcm96` Transit key type; the backend name alone does not determine the cipher. |
| [`XChaCha20Poly1305Backend`](bytes-api.md#local-xchacha20-poly1305) | Distributed local writers requiring a 256-bit key and 192-bit random nonce. Not NIST approved. |
| [`FernetBackend`](bytes-api.md#local-fernet) | Existing-format compatibility. Its 32-byte secret splits into AES-128 and HMAC keys. |
| [`MLKEM1024HPKEBackend`](bytes-api.md#local-ml-kem-1024-hpke) | Public-key encryption with ML-KEM-1024, HKDF-SHA512 and AES-256-GCM. Validate the draft HPKE profile, provider capability and recovery. |
| [`RSAOAEP256AESGCMBackend`](bytes-api.md#local-classical-rsa) and `RSAOAEPBackend` | Classical compatibility only; RSA is not quantum resistant, including when wrapping a symmetric key. Strict PQC refuses both. |

For long-term data confidentiality, prefer AES-256-GCM. The
[NIST PQC FAQ](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs)
permits continued AES-128, AES-192 and AES-256 use and recommends AES-256-GCM
with random IV as an option for PQC submissions. DCF's 256-bit recommendation
adds margin; it is not a NIST requirement to retire AES-128. Grover's algorithm
gives an idealized quadratic exhaustive-search speedup (about 2¹²⁸ quantum
queries for 256-bit keys versus 2⁶⁴ for 128-bit keys). This is not a practical
attack-cost or end-to-end authentication guarantee. See
[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final),
[SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), and
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) for AES, GCM and ML-KEM.

Protect keys, recovery material, transport and authorized writes. Algorithm
selection does not establish FIPS 140 validation of DCF or its dependencies.

## Enforce NIST-aligned post-quantum guidance

This application policy is off by default. Before enabling it, inventory and
verify recovery of existing values and migrate any incompatible routes; changing
the flag does not migrate ciphertext. Load Django settings before constructing
backends, keep policy stable for the process lifetime, and rebuild affected
Vault profiles/pools when changing the policy.

```python
DCF_FORCE_NIST_PQC_GUIDANCE = True
DCF_ACCEPTED_INSECURE_FALLBACKS = ()
```

The flag must be a boolean. When enabled, the exception setting must be an
exact list, tuple, set or frozenset of `InsecureFallbacks` members. Without
exceptions, the policy permits only the shipped `AESGCMBackend`, the fixed
`MLKEM1024HPKEBackend` profile (or its public-only encryptor for direct writes),
and compliant `VaultTransitBackend`. Every envelope read/write route must comply.
Opaque custom backends, RSA, XChaCha and Fernet are refused for both modes unless
a listed exception explicitly allows the backend. The AES-GCM usage budget still
applies.

### Vault transport

HTTPS peer and hostname verification are required by default, even with strict
policy off. Strict HTTPS additionally requires:

- TLS 1.3 and `TLS_AES_256_GCM_SHA384`.
- Negotiated hybrid ML-KEM from `X25519MLKEM768`, `SecP256r1MLKEM768` or
  `SecP384r1MLKEM1024`; no classical-only fallback.
- A valid trusted chain with RSA keys of at least 3072 bits or ECDSA P-384/P-521
  keys, and SHA-2 signatures (SHA-256 or larger). For RSA-PSS signatures,
  MGF1 must use the same digest and the salt must have that digest length.
- Runtime verification of the negotiated parameters before transmitting
  credentials or application data. This requires Python 3.15 with sufficiently
  capable OpenSSL; older or incapable runtimes must refuse strict HTTPS Vault.
  Local AES-256-GCM remains available on supported Python versions.

Classical certificates are transitional authentication, not post-quantum
certificate authentication. See the [NIST transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines),
[Python TLS controls](https://docs.python.org/3.15/library/ssl.html), and
[OpenSSL supported groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/).

### Vault key policy

Strict Vault needs authoritative metadata proving a non-derived, non-convergent
`aes256-gcm96` key for the specific version, with the same principal and
transport as the operation. Grant only the narrow encrypt/decrypt permissions
and read access to that key's metadata, including specific version metadata
where required, not create/rotate/delete/export privileges. Encryption pins the
verified latest version. Decryption verifies the version in the token. Refused,
missing or ambiguous evidence prevents dispatch; no exception weakens this.
Vault Community Edition cannot always prove older-version algorithms, so such
reads fail closed rather than guess. Strict batches may make metadata GETs in
order to check pinned body limits, but must never send an over-budget data POST.
See [Transit key metadata](https://developer.hashicorp.com/vault/api-docs/secret/transit#read-key).
The operator must prevent key deletion/recreation or restore between approval
and use, and verify recovery before enabling the policy.

### Explicit policy exceptions

An exception widens only its named allowlist. It does not acknowledge failure as
success or trigger a retry. The setting is ignored when the strict flag is off.
For example, the [Go TLS stack](https://pkg.go.dev/crypto/tls) and
[Caddy](https://caddyserver.com/docs/caddyfile/directives/tls) do not expose
configuration for individual TLS 1.3 suites. You can explicitly accept AES-128
while keeping hybrid key exchange mandatory:

```python
from django_cryptic_fields import InsecureFallbacks

DCF_FORCE_NIST_PQC_GUIDANCE = True
DCF_ACCEPTED_INSECURE_FALLBACKS = (InsecureFallbacks.AES_128_GCM,)
```

| Member | Permits only |
| --- | --- |
| `AES_128_GCM` | `TLS_AES_128_GCM_SHA256`; not AES-128 Transit keys. |
| `CHACHA20_POLY1305` | `TLS_CHACHA20_POLY1305_SHA256`; not a local or Transit backend. |
| `ECDSA_P256_CERTIFICATES` | P-256 certificate keys and the matching server signature scheme. |
| `RSA_2048_CERTIFICATES` | RSA certificate keys of at least 2048 bits. |
| `NO_TLS_VAULT` | Explicit HTTP origin at literal `127.0.0.1` or `[::1]`, optionally with a port. |
| `XCHACHA20_POLY1305` | Shipped local XChaCha20-Poly1305, including envelope routes. |
| `FERNET` | Shipped local Fernet, including envelope routes. |

The name describes exceptions to this conservative policy, not universal
insecurity. Go may negotiate an accepted suite even when AES-256 is available.
Certificate exceptions still require hostname, valid trusted chain and approved
signature parameters. There is no exception for disabled peer verification,
classical-only HTTPS, other TLS versions, RSA backends or unknown Transit algorithms.

**Warning:** `NO_TLS_VAULT` sends credentials and data in plaintext without
cryptographic peer authentication. Accept it only for services sharing a trusted
loopback network namespace with a controlled listener and local traffic. No CA
bundle, hostname (even `localhost`), LAN/private address, redirect or proxy
routing is accepted for HTTP. This exception never downgrades HTTPS or allows an
HTTPS failure to retry over HTTP. Rebuild the profile before further requests
when removing an exception.
