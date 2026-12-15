VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# "go run pkg@version" ignores go.mod: export the toolchain it pins.
export GOTOOLCHAIN := $(shell sed -n 's/^toolchain //p' go.mod)

# Keeps Go tooling out of web/node_modules.
GO_PACKAGES := ./cmd/... ./internal/...

GOLANGCI_LINT_VERSION := v2.15.0
GOVULNCHECK_VERSION   := v1.1.4
OAPI_CODEGEN_VERSION  := v2.9.0
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
GOVULNCHECK   := go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
OAPI_CODEGEN  := go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@$(OAPI_CODEGEN_VERSION)
CYCLONEDX_GOMOD_VERSION := v1.12.0
COSIGN_VERSION          := v3.1.6
ACTIONLINT_VERSION      := v1.7.12
CYCLONEDX_GOMOD := go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@$(CYCLONEDX_GOMOD_VERSION)
# cosign needs a newer Go than Drydock: the go command fetches it, checksum verified.
COSIGN          := GOTOOLCHAIN=auto go run github.com/sigstore/cosign/v3/cmd/cosign@$(COSIGN_VERSION)

ACTIONLINT      := go run github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION)

RELEASE_PLATFORMS := linux/amd64 linux/arm64

DOCS_LANGS := fr en
MOCKUPS_PORT ?= 8080
DOCS_PORT ?= 8081

CONTAINER ?= podman
IMAGE ?= drydock:$(VERSION)
# Podman writes OCI images by default, which drop the HEALTHCHECK; Docker needs no flag.
IMAGE_FORMAT = $(if $(findstring podman,$(CONTAINER)),--format docker)

DB_CONTAINER := drydock-db
DB_PORT ?= 54329
DB_IMAGE := docker.io/library/postgres:18.7-alpine@sha256:4239b4eefbca93fc6c8acc998198c6fdccfdf74d1c05f4aebf882998bdc01411
LISTEN ?= 127.0.0.1:8443

KROKI_PORT ?= 8000
KROKI_POD := drydock-kroki
KROKI_IMAGE := docker.io/yuzutech/kroki@sha256:1a02c19832a8f5a0f9d76683662d16e16b3158656c2bfcb452dd9c49cab5b91c
KROKI_MERMAID_IMAGE := docker.io/yuzutech/kroki-mermaid@sha256:8f9b9f2908663bf9881e2321b0638a07eb8cc9beb3a18085f32723c273acaac9

.DEFAULT_GOAL := help

.PHONY: help
help: ## List the available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z0-9-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

##@ Build

.PHONY: build
build: web-build build-go ## Build the web interface, then the drydock binary into bin/

.PHONY: build-go
build-go: ## Build the drydock binary with whatever interface is already compiled
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/drydock ./cmd/drydock

.PHONY: web-build
web-build: web/node_modules ## Compile the web interface into internal/webui/dist
	cd web && npm run build

.PHONY: image
image: docs-embed ## Build the container image, documentation included
	$(CONTAINER) build $(IMAGE_FORMAT) --build-arg VERSION=$(VERSION) --tag $(IMAGE) .

.PHONY: release
release: docs-embed web-build ## Build the release files into dist/: binaries, SBOMs and their checksums
	@mkdir -p dist && find dist -maxdepth 1 -type f -delete
	for p in $(RELEASE_PLATFORMS); do \
		GOOS=$${p%/*} GOARCH=$${p#*/} CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X main.version=$(VERSION)" \
			-o dist/drydock-$(VERSION)-$${p%/*}-$${p#*/} ./cmd/drydock || exit 1; \
	done
	$(MAKE) --no-print-directory sbom
	cd dist && sha256sum drydock-* > SHA256SUMS

.PHONY: sbom
# The server SBOM is read from the built binary: the source mode cannot open a SHA-256 repository.
sbom: web/node_modules ## Write the CycloneDX SBOMs of the server and of the web interface into dist/ (after release)
	@mkdir -p dist
	$(CYCLONEDX_GOMOD) bin -json -licenses -version $(VERSION) -output dist/drydock-$(VERSION).go.cdx.json dist/drydock-$(VERSION)-linux-amd64
	@jq '.metadata.component.licenses = [{"license": {"id": "AGPL-3.0-only"}}]' dist/drydock-$(VERSION).go.cdx.json > dist/sbom.tmp && \
		mv dist/sbom.tmp dist/drydock-$(VERSION).go.cdx.json
	cd web && npx --no-install cyclonedx-npm --omit dev --output-format JSON --output-reproducible \
		--output-file ../dist/drydock-$(VERSION).web.cdx.json

.PHONY: release-sign
release-sign: ## Sign dist/SHA256SUMS with Sigstore, keyless: run by the release workflow
	$(COSIGN) sign-blob --yes --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS

.PHONY: image-sign
image-sign: ## Sign a pushed image and attest its SBOMs: make image-sign IMAGE_REF=registry/drydock@sha256:...
	@case "$(IMAGE_REF)" in *@sha256:*) ;; *) echo "IMAGE_REF must name the image by its digest" >&2; exit 1;; esac
	$(COSIGN) sign --yes $(IMAGE_REF)
	$(COSIGN) attest --yes --type cyclonedx --predicate dist/drydock-$(VERSION).go.cdx.json $(IMAGE_REF)

.PHONY: image-scan
image-scan: ## Check that the container image runs unprivileged and has no known vulnerability (needs trivy)
	@test "$$($(CONTAINER) image inspect --format '{{.Config.User}}' $(IMAGE))" = "65532:65532" || { echo "the image must run as 65532:65532"; exit 1; }
	@mkdir -p build && $(CONTAINER) save $(IMAGE) > build/image.tar
	trivy image --input build/image.tar --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed

.PHONY: sudoers-test
sudoers-test: ## Check the sudo rules of deploy/machine with the real sudo, in containers
	$(CONTAINER) run --rm -v ./deploy/machine:/src:Z,ro docker.io/rockylinux/rockylinux:9 sh /src/test/sudoers.sh sudoers strict
	$(CONTAINER) run --rm -v ./deploy/machine:/src:Z,ro docker.io/library/almalinux:10 sh /src/test/sudoers.sh sudoers strict
	$(CONTAINER) run --rm -v ./deploy/machine:/src:Z,ro docker.io/rockylinux/rockylinux:9 sh /src/test/sudoers.sh sudoers-wildcard

.PHONY: generate
generate: web/node_modules node_modules ## Regenerate the code and reference pages derived from the API and the CLI
	$(OAPI_CODEGEN) -config internal/api/oapi-codegen.yaml api/openapi.yaml
	node api/policy.mjs
	gofmt -w internal/api/policy.gen.go
	cd web && npm run generate
	@mkdir -p build && go run ./cmd/drydock help 2> build/usage.txt
	node docs/tools/reference.mjs build/usage.txt

##@ Checks

.PHONY: fmt
fmt: ## Format the Go sources
	$(GOLANGCI_LINT) fmt $(GO_PACKAGES)

.PHONY: fmt-check
fmt-check: ## Fail if a Go source is not formatted
	$(GOLANGCI_LINT) fmt --diff $(GO_PACKAGES)

.PHONY: vet
vet: ## Run go vet
	go vet $(GO_PACKAGES)

.PHONY: lint
lint: ## Run the Go linters
	$(GOLANGCI_LINT) run $(GO_PACKAGES)

.PHONY: test
test: ## Run the Go unit tests with the race detector
	go test -race $(GO_PACKAGES)

# "@": do not echo recipes that carry a credential.
.PHONY: test-db
test-db: ## Run the tests that need PostgreSQL (needs db-up)
	@DRYDOCK_TEST_DATABASE_URL="$(DATABASE_URL)" go test -race -count=1 ./internal/store/ ./internal/server/

# Each target reads untrusted input: what a machine sends back, or a public feed.
FUZZ_TARGETS := vercmp/FuzzCompare software/FuzzParse scap/FuzzParseResults scap/FuzzParseBenchmark vulnfeed/FuzzFeeds
FUZZ_TIME ?= 30s

.PHONY: fuzz
fuzz: ## Fuzz the parsers of untrusted input, FUZZ_TIME each
	@$(foreach t,$(FUZZ_TARGETS),go test ./internal/$(dir $(t)) -run '^$$' -fuzz '^$(notdir $(t))$$' -fuzztime $(FUZZ_TIME) &&) true

.PHONY: vuln
vuln: ## Report known vulnerabilities reachable from the Go code
	$(GOVULNCHECK) $(GO_PACKAGES)

.PHONY: generate-check
generate-check: generate ## Fail if the generated code is out of date
	git diff --exit-code -- internal/api web/src/api/schema.gen.ts docs/fr/modules/ROOT/partials docs/en/modules/ROOT/partials

.PHONY: workflow-lint
workflow-lint: ## Check the GitHub workflows
	$(ACTIONLINT) .github/workflows/*.yml

.PHONY: web-check
web-check: web/node_modules ## Type-check, lint, unit-test and audit the web interface
	cd web && npm run typecheck && npm run lint && npm test && npm audit

E2E_DATABASE_URL ?= $(subst /drydock?,/drydock_e2e?,$(DATABASE_URL))

.PHONY: e2e-db
e2e-db: ## Recreate the database of the end-to-end tests (needs db-up)
	@$(CONTAINER) exec $(DB_CONTAINER) psql --quiet --username drydock --dbname drydock \
		--command "DROP DATABASE IF EXISTS drydock_e2e WITH (FORCE)" --command "CREATE DATABASE drydock_e2e"

.PHONY: e2e-run
e2e-run: build build-devidp ## Run the Playwright tests against E2E_DATABASE_URL
	@cd web && DRYDOCK_DATABASE_URL="$(E2E_DATABASE_URL)" npm run e2e -- $(E2E_ARGS)

.PHONY: docs-screenshots
docs-screenshots: e2e-db build build-devidp ## Regenerate the screenshots of the documentation
	@cd web && DRYDOCK_DATABASE_URL="$(E2E_DATABASE_URL)" npm run screenshots

.PHONY: e2e
e2e: e2e-db e2e-run ## Run the Playwright tests on a fresh local database

.PHONY: check
check: fmt-check lint test vuln generate-check web-check workflow-lint ## Run every check except the end-to-end tests

.PHONY: hooks
hooks: ## Enable the repository git hooks
	git config core.hooksPath .githooks

##@ Run locally

DEV_SECRETS := POSTGRES_PASSWORD DEVIDP_CLIENT_SECRET KEYCLOAK_CLIENT_SECRET KEYCLOAK_ADMIN_PASSWORD KEYCLOAK_TEST_PASSWORD

# Adds the missing secrets; existing values are kept.
.PHONY: dev-secrets
dev-secrets:
	@umask 077 && touch .env.dev && for name in $(DEV_SECRETS); do \
		grep -q "^$$name=" .env.dev || printf '%s=%s\n' "$$name" "$$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" >> .env.dev; \
	done; \
	grep -q "^DRYDOCK_SECRET_KEY=" .env.dev || printf 'DRYDOCK_SECRET_KEY=%s\n' "$$(head -c 32 /dev/urandom | base64)" >> .env.dev

.env.dev: dev-secrets

dev_secret = $(shell sed -n 's/^$(1)=//p' .env.dev 2>/dev/null)

KEYCLOAK_IMAGE := quay.io/keycloak/keycloak:26.8.2
KEYCLOAK_CONTAINER := drydock-keycloak
KEYCLOAK_PORT ?= 8446
KEYCLOAK_URL := http://127.0.0.1:$(KEYCLOAK_PORT)

# IDP selects the identity provider of a local "serve": devidp or keycloak.
IDP ?= devidp
ifeq ($(IDP),keycloak)
OIDC_ISSUER = $(KEYCLOAK_URL)/realms/drydock
OIDC_CLIENT_ID = drydock
OIDC_CLIENT_SECRET = $(call dev_secret,KEYCLOAK_CLIENT_SECRET)
else
OIDC_ISSUER = http://$(DEVIDP_LISTEN)
OIDC_CLIENT_ID = drydock-dev
OIDC_CLIENT_SECRET = $(DEVIDP_SECRET)
endif

DEVIDP_LISTEN ?= 127.0.0.1:8445
DEVIDP_SECRET = $(shell sed -n 's/^DEVIDP_CLIENT_SECRET=//p' .env.dev 2>/dev/null)

# Environment of a local "serve".
define DEV_ENV
DRYDOCK_DATABASE_URL="$(DATABASE_URL)" \
DRYDOCK_PUBLIC_URL="http://$(LISTEN)" \
DRYDOCK_OIDC_ISSUER="$(OIDC_ISSUER)" \
DRYDOCK_OIDC_CLIENT_ID="$(OIDC_CLIENT_ID)" \
DRYDOCK_OIDC_CLIENT_SECRET="$(OIDC_CLIENT_SECRET)" \
DRYDOCK_ADMIN_GROUPS=drydock-admins \
DRYDOCK_OPERATOR_GROUPS=drydock-operators \
DRYDOCK_VIEWER_GROUPS=drydock-viewers \
DRYDOCK_SECRET_KEY="$(call dev_secret,DRYDOCK_SECRET_KEY)"
endef

DATABASE_URL ?= postgres://drydock:$(shell sed -n 's/^POSTGRES_PASSWORD=//p' .env.dev 2>/dev/null)@127.0.0.1:$(DB_PORT)/drydock?sslmode=disable

.PHONY: db-up
db-up: .env.dev ## Start a local PostgreSQL for development
	$(CONTAINER) run --detach --name $(DB_CONTAINER) --env-file .env.dev \
		--env POSTGRES_USER=drydock --env POSTGRES_DB=drydock \
		--publish 127.0.0.1:$(DB_PORT):5432 --volume $(DB_CONTAINER)-data:/var/lib/postgresql \
		$(DB_IMAGE)

.PHONY: db-down
db-down: ## Stop the local PostgreSQL, keeping its data volume
	$(CONTAINER) rm --force $(DB_CONTAINER)

.PHONY: build-devidp
build-devidp:
	CGO_ENABLED=0 go build -o bin/devidp ./cmd/devidp
	CGO_ENABLED=0 go build -o bin/devssh ./cmd/devssh
	CGO_ENABLED=0 go build -o bin/devfeeds ./cmd/devfeeds
	CGO_ENABLED=0 go build -o bin/devmail ./cmd/devmail
	CGO_ENABLED=0 go build -o bin/devldap ./cmd/devldap

.PHONY: devidp
devidp: build-devidp .env.dev ## Run the development identity provider (no password, loopback only)
	@DEVIDP_CLIENT_SECRET="$(DEVIDP_SECRET)" ./bin/devidp -listen $(DEVIDP_LISTEN) -redirect http://$(LISTEN)/auth/callback

.PHONY: keycloak-up
keycloak-up: dev-secrets ## Start Keycloak with the Drydock test realm (loopback only)
	@mkdir -p build/keycloak && sed \
		-e 's|@CLIENT_SECRET@|$(call dev_secret,KEYCLOAK_CLIENT_SECRET)|' \
		-e 's|@TEST_PASSWORD@|$(call dev_secret,KEYCLOAK_TEST_PASSWORD)|' \
		-e 's|@PUBLIC_URL@|http://$(LISTEN)|' \
		deploy/keycloak/drydock-realm.json > build/keycloak/drydock-realm.json
	@$(CONTAINER) run --detach --name $(KEYCLOAK_CONTAINER) \
		--publish 127.0.0.1:$(KEYCLOAK_PORT):8080 \
		--env KC_BOOTSTRAP_ADMIN_USERNAME=admin \
		--env KC_BOOTSTRAP_ADMIN_PASSWORD="$(call dev_secret,KEYCLOAK_ADMIN_PASSWORD)" \
		--env KC_HOSTNAME=$(KEYCLOAK_URL) \
		--volume $(CURDIR)/build/keycloak/drydock-realm.json:/opt/keycloak/data/import/drydock-realm.json:ro,Z \
		$(KEYCLOAK_IMAGE) start-dev --import-realm

.PHONY: keycloak-down
keycloak-down: ## Stop and remove Keycloak
	$(CONTAINER) container rm --force $(KEYCLOAK_CONTAINER)

.PHONY: keycloak-info
keycloak-info: ## Print the Keycloak addresses and test credentials
	@echo "Sign in to Drydock (http://$(LISTEN), started with: make run IDP=keycloak)"
	@echo "  users      alice, zoe, oscar, victor, paul, nora"
	@echo "  password   $(call dev_secret,KEYCLOAK_TEST_PASSWORD)"
	@echo
	@echo "Keycloak admin console ($(KEYCLOAK_URL)/admin), to manage the realm"
	@echo "  user       admin   (the test users above do not exist here)"
	@echo "  password   $(call dev_secret,KEYCLOAK_ADMIN_PASSWORD)"

.PHONY: run
run: build .env.dev ## Build and run Drydock on http://$(LISTEN); IDP=keycloak to use Keycloak
	@$(DEV_ENV) ./bin/drydock serve -listen $(LISTEN)

.PHONY: mockups
mockups: ## Serve the UI mock-ups on http://127.0.0.1:$(MOCKUPS_PORT)
	python3 -m http.server $(MOCKUPS_PORT) --bind 127.0.0.1 --directory design/mockups

##@ Documentation

.PHONY: kroki-up
kroki-up: ## Start the local Kroki diagram server
	$(CONTAINER) pod create --name $(KROKI_POD) --publish 127.0.0.1:$(KROKI_PORT):8000
	$(CONTAINER) run --detach --pod $(KROKI_POD) --name $(KROKI_POD)-mermaid $(KROKI_MERMAID_IMAGE)
	$(CONTAINER) run --detach --pod $(KROKI_POD) --name $(KROKI_POD)-core \
		--env KROKI_MERMAID_HOST=localhost $(KROKI_IMAGE)

.PHONY: kroki-down
kroki-down: ## Stop and remove the local Kroki diagram server
	$(CONTAINER) pod rm --force $(KROKI_POD)

.PHONY: docs-parity
docs-parity: ## Fail if a documentation file exists in one language only
	@mkdir -p build/parity && status=0 && \
	for lang in $(DOCS_LANGS); do \
		(cd docs/$$lang && find . -type f | sort) > build/parity/$$lang || status=1; \
	done && \
	for lang in $(DOCS_LANGS); do \
		diff build/parity/$(firstword $(DOCS_LANGS)) build/parity/$$lang || status=1; \
	done && \
	if [ $$status -ne 0 ]; then echo "docs-parity: the language trees differ" >&2; exit 1; fi

# The documentation theme reuses the tokens, styles and fonts of the interface.
.PHONY: docs-theme
docs-theme:
	@mkdir -p docs/ui/assets/fonts
	@cp web/src/styles/tokens.css web/src/styles/base.css docs/ui/css/
	@cp web/src/assets/fonts/*.woff2 docs/ui/assets/fonts/
	@cp web/public/favicon.svg docs/ui/favicon.svg

# Set DOCS_BASE_URL to build the sites for a public address, such as GitHub Pages.
.PHONY: docs
docs: node_modules docs-parity docs-theme ## Build the documentation sites into build/site/<lang> (needs kroki-up)
	@for lang in $(DOCS_LANGS); do \
		npx antora --attribute kroki-server-url=http://127.0.0.1:$(KROKI_PORT) $(if $(DOCS_BASE_URL),--url $(DOCS_BASE_URL)/$$lang --attribute page-public-site=true) \
			antora-playbook.$$lang.yml || exit 1; \
	done

.PHONY: docs-embed
docs-embed: docs ## Copy the built documentation where the binary embeds it
	@mkdir -p internal/docsite/dist
	@for lang in $(DOCS_LANGS); do \
		mkdir -p internal/docsite/dist/$$lang && cp -R build/site/$$lang/. internal/docsite/dist/$$lang/ || exit 1; \
	done

.PHONY: docs-serve
docs-serve: ## Serve the built documentation on http://127.0.0.1:$(DOCS_PORT)
	python3 -m http.server $(DOCS_PORT) --bind 127.0.0.1 --directory build/site

node_modules: package.json package-lock.json
	npm ci
	@touch node_modules

web/node_modules: web/package.json web/package-lock.json
	cd web && npm ci
	@touch web/node_modules

.PHONY: clean
clean: ## Remove build outputs
	rm -rf bin build
