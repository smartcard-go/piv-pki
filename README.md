# piv-pki

A public key infrastructure for PIV cards: it issues the credentials a card
holds, as FIPS 201-3 and SP 800-73-5 lay them out, the certificates for its
keys and the objects its issuer signs. It is a Go library, package `pki`, and
a command, `piv-pki`, on Linux, macOS and Windows.

It is being built. It makes a PKI from scratch, revokes and publishes CRLs,
and has the certificate profiles of every card slot; enrolling a card comes
next.

## Use

```
export PIV_PKI_DIR=~/pki                # or --dir; the current directory by default
piv-pki init --organization "Example Org" --country SE \
    --base-url http://pki.example.com/piv --agency-code 1234 --system-code 5678
piv-pki ca list                         # the root CA, issuing CA and content signing key
piv-pki list                            # every certificate issued; --json for scripts
piv-pki verify                          # check the card in the reader against the PKI; --no-pin, --json
piv-pki revoke --serial 3C94…           # or --card <Card UUID>; signs the CRL
piv-pki crl                             # sign the CRLs again, before they lapse, and the bundles
```

`init` makes a root CA, an issuing CA it certifies, and a content signing key the
issuing CA certifies, P-384 by default. Each key is encrypted (PKCS #8, PBES2
with PBKDF2 and AES-256, as OpenSSL reads it) with a passphrase from
`PIV_PKI_PASSPHRASE`, or typed at the terminal.

- **Profiles.** `--profile piv` (the default) or `piv-i`. A PIV PKI names its
  FASC-N agency and system codes; a PIV-I one uses 9999, as PIV-I cards do.
- **Policies.** The certificate policies are the PKI's own: under
  `--policy-arc` if you have an OID arc, or else a new one under 2.25, which
  needs no registration. The PKI never asserts the federal PIV or PIV-I
  policies; those are the federal PKI's to assert.
- **URLs.** Certificates name where their issuer's CRL and certificate are:
  `<base-url>/<CA>.crl` and `<base-url>/<CA>.p7c`, the certificates issued
  to that CA. The root's certificate names `<base-url>/<root>-issued.p7c`,
  the CA certificates it issued. The base URL is http,
  never https: a relying party fetching a CRL over https would have to check
  the server's certificate with that very CRL.
- **Authorities.** Several issuing CAs and content signing keys can live side by
  side, each named and published at its own URLs, so that a new one takes
  over without breaking the old ones' certificates.

The PKI's directory:

| Path | What it is |
|---|---|
| `pki.json` | the configuration: profile, organization, base URL, policies, FASC-N codes, validity, algorithms |
| `ca/<name>/` | an authority: `authority.json`, `certificate.pem`, and `key.pem`, encrypted |
| `issued/<serial>.json` | every certificate issued, and its revocation; private, as it names the cardholders |
| `publish/` | what is served under the base URL: the CRLs, and the CAs' certificate bundles (`.p7c`) |

## Install

From a [release](https://github.com/smartcard-go/piv-pki/releases): an
archive for Linux, macOS or Windows, on x86_64 or arm64, or a `.deb` or
`.rpm` package. Each download's provenance is signed:

```
gh attestation verify piv-pki_Linux_x86_64.tar.gz --owner smartcard-go
```

Or with Go:

```
go install github.com/smartcard-go/piv-pki/cmd/piv-pki@latest
```

## Layout

| Package | What it is |
|---|---|
| `pki` (the module's root) | the PKI: its configuration, authorities, certificate profiles, record and CRLs |
| `internal/pkcs8` | encrypted private keys, PKCS #8 with PBES2 |
| `cmd/piv-pki` | the command |

## Development

```
make test    # with the race detector
make vet     # for Linux, macOS and Windows
make lint
make tidy    # the module's and the tools' go.mod
make generate  # the enums' String and text methods, with enumer
```

CI runs the tests on Linux and Windows, and vets every platform there.
`make release` tags the next version on `main`, as svu works it out, and
pushes the tag; the release workflow runs CI on it, then publishes the
archives and packages with GoReleaser.
