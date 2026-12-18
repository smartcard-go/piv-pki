OSES := darwin linux windows

.PHONY: generate codegen web build vet test cover vuln licenses notices lint tidy release

generate:
	go generate ./...

codegen:
	sqlc generate -f sqlc.yaml
	buf generate --template buf.gen.yaml

web:
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web build

build:
	CGO_ENABLED=0 go build -o piv-pki ./cmd/piv-pki
	CGO_ENABLED=0 go build -o piv-pki-server ./cmd/piv-pki-server

# vet each platform the module is used on, as its callers' builds will.
vet:
	@for os in $(OSES); do GOOS=$$os go vet ./... || exit 1; done

test:
	go test -race ./...

cover:
	go test -cover ./...

# Needs the network, for the vulnerability database.
vuln:
	govulncheck ./...

LICENSES_ALLOWED := 0BSD,Apache-2.0,Artistic-2.0,BSD-2-Clause,BSD-2-Clause-Views,BSD-3-Clause,BSL-1.0,CC0-1.0,EPL-1.0,EPL-2.0,GNU-All-permissive-Copying-License,GPL-2.0-only,GPL-2.0-or-later,GPL-3.0-only,GPL-3.0-or-later,ISC,LGPL-2.1-only,LGPL-2.1-or-later,LGPL-3.0-only,LGPL-3.0-or-later,MIT,MIT-0,MPL-2.0,NCSA,PostgreSQL,Python-2.0,Unlicense,Zlib

# The organization's own modules are not third parties: their license is
# LICENSE. cactus/go-statsd-client and nexus-rpc/nexus-proto-annotations are
# verified MIT-licensed on GitHub (pulled transitively by Temporal), but their
# subpackages omit a LICENSE file where go-licenses looks for it.
OWN := github.com/smartcard-go
LICENSES_IGNORE := --ignore $(OWN) --ignore github.com/cactus/go-statsd-client --ignore github.com/nexus-rpc/nexus-proto-annotations

# Every dependency's license must be one this project may ship under.
licenses:
	@tool=$$(go tool -modfile=tools/go.mod -n go-licenses); \
	for os in $(OSES); do \
		GOOS=$$os GOARCH=amd64 $$tool check ./... $(LICENSES_IGNORE) --allowed_licenses=$(LICENSES_ALLOWED) || exit 1; \
	done

# The license texts that go with the released binaries: MIT and Apache-2.0 both
# ask for them to be shipped alongside. Each OS links a different set, Windows
# golang.org/x/sys among them, so every OS's are gathered into one tree.
notices:
	@tool=$$(go tool -modfile=tools/go.mod -n go-licenses); tmp=$$(mktemp -d); \
	rm -rf $(CURDIR)/THIRD_PARTY_LICENSES; \
	for os in $(OSES); do \
		GOOS=$$os GOARCH=amd64 $$tool save ./cmd/piv-pki $(LICENSES_IGNORE) --save_path=$$tmp/$$os --force || exit 1; \
		chmod -R u+w $$tmp/$$os; \
		mkdir -p $(CURDIR)/THIRD_PARTY_LICENSES && cp -R $$tmp/$$os/. $(CURDIR)/THIRD_PARTY_LICENSES/ || exit 1; \
	done; \
	rm -rf $$tmp

lint:
	golangci-lint run ./...

tidy:
	go mod tidy
	cd tools && go mod tidy

# Tag the next version on main and push it, which starts the release workflow.
# BUMP is next (the default: what svu works out from the commits, at least a
# patch), or patch, minor or major. The tag is lightweight, so it carries no
# tagger name or address.
BUMP ?= next

release:
	@test "$$(git branch --show-current)" = main || { echo "release from main" >&2; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "the working tree has changes" >&2; exit 1; }
	@git fetch --quiet --tags origin main
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "main differs from origin/main: pull or push first" >&2; exit 1; }
	@tag=$$(go tool -modfile=tools/go.mod svu $(BUMP)) && \
	echo "tagging $$tag at $$(git rev-parse --short HEAD)" && \
	git tag "$$tag" && git push origin "$$tag"
