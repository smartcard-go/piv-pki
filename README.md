# piv-pki

A public key infrastructure for PIV cards: it issues the credentials a card
holds, as FIPS 201-3 and SP 800-73-5 lay them out, the certificates for its
keys and the objects its issuer signs. It is a Go library, package `pki`, and
a command, `piv-pki`, on Linux, macOS and Windows.

It is being built: the library and the command do nothing yet.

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
| `pki` (the module's root) | the library |
| `cmd/piv-pki` | the command |

## Development

```
make test    # with the race detector
make vet     # for Linux, macOS and Windows
make lint
make tidy    # the module's and the tools' go.mod
```

CI runs the tests on Linux and Windows, and vets every platform there.
`make release` tags the next version on `main`, as svu works it out, and
pushes the tag; the release workflow runs CI on it, then publishes the
archives and packages with GoReleaser.
