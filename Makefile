# arata のビルド・テスト・lint。Go は $HOME/.local/go に展開した公式 tarball を想定 (README 参照)。
GO ?= $(firstword $(wildcard $(HOME)/.local/go/bin/go) $(shell command -v go 2>/dev/null))
GOLANGCI ?= $(firstword $(wildcard $(HOME)/go/bin/golangci-lint) $(shell command -v golangci-lint 2>/dev/null))
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin

.PHONY: build build-local test test-terraform fuzz lint vet fmt clean scan-sensitive scan-sensitive-push scan-sensitive-history scan-sensitive-github

CMDS := arata aratam

## build: arata と aratam の linux/arm64 と linux/amd64 の静的バイナリを bin/ に作る
build:
	for c in $(CMDS); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/$$c-linux-arm64 ./cmd/$$c || exit 1; \
		CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/$$c-linux-amd64 ./cmd/$$c || exit 1; \
	done

## build-local: このホスト向けのバイナリを bin/arata と bin/aratam に作る
build-local:
	for c in $(CMDS); do CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/$$c ./cmd/$$c || exit 1; done

## test: 全テスト (ユニット + コマンドレベル e2e)
test:
	$(GO) test ./...

## test-terraform: arata repo init が書き出す Terraform を、terraform fmt / validate で確かめる
## (terraform が PATH に要る。provider の取得でレジストリに繋ぐ。plan も apply もせず、実際の GitHub には繋がない。ADR 0059・0060。CI の supply-chain.yml と同じ)
test-terraform:
	$(GO) run ./tools/tfprovidergate -days 7 examples/audit-repo/github/.terraform.lock.hcl
	ARATA_TEST_TERRAFORM=1 $(GO) test ./internal/repoinit -run 'Terraform' -count=1 -v

## fuzz: ファズテストを対象ごとに FUZZTIME ずつ探索する (ADR 0041、docs/fuzzing.md。CI の fuzz.yml と同じ)
FUZZTIME ?= 30s
fuzz:
	GO=$(GO) tools/fuzz.sh $(FUZZTIME)

## vet: go vet
vet:
	$(GO) vet ./...

## lint: go vet + golangci-lint (入っていれば。設定は .golangci.yml。gosec と staticcheck を含み、CI の sast.yml と同じ)
lint: vet
	@if [ -n "$(GOLANGCI)" ]; then $(GOLANGCI) run ./...; else echo "golangci-lint not found; skipped (go vet only)"; fi

fmt:
	$(GO) fmt ./...

# 公開できない情報の検査 (ADR 0036、docs/sensitive-scan.md)。語の一覧はリポジトリの外に置く
SENSITIVE_PATTERNS_FILE ?= $(HOME)/.config/arata/sensitive-patterns.txt
GITLEAKS ?= $(BIN)/gitleaks
GITLEAKS_FLAGS := --no-banner --redact -c .gitleaks.toml

$(BIN)/gitleaks:
	tools/install-gitleaks.sh $(BIN)

## scan-sensitive: 作業ツリーの禁止語と、まだコミットしていない変更の秘密を調べる (pre-commit に使える)
scan-sensitive: $(GITLEAKS)
	$(GO) run ./tools/wordscan -patterns $(SENSITIVE_PATTERNS_FILE) -mode tree
	$(GITLEAKS) git $(GITLEAKS_FLAGS) --pre-commit .

## scan-sensitive-push: push の前に、送るコミット (上流が無ければ origin/main から) の秘密と禁止語を調べる (ADR 0108)
scan-sensitive-push: $(GITLEAKS)
	GITLEAKS=$(GITLEAKS) tools/scan-commits.sh --unpushed
	if git rev-parse --verify --quiet '@{upstream}' >/dev/null 2>&1; then r='@{upstream}..HEAD'; else r=origin/main..HEAD; fi; \
	$(GO) run ./tools/wordscan -patterns $(SENSITIVE_PATTERNS_FILE) -mode history -range "$$r"

## scan-sensitive-history: 全履歴の禁止語と秘密を調べる (main の CI と定期実行と同じ)
scan-sensitive-history: $(GITLEAKS)
	$(GO) run ./tools/wordscan -patterns $(SENSITIVE_PATTERNS_FILE) -mode history
	GITLEAKS=$(GITLEAKS) tools/scan-commits.sh --all

## scan-sensitive-github: GitHub 上の本文 (PR・Issue・コメント・Release) を調べる。gh の認証が要る
scan-sensitive-github: $(GITLEAKS)
	tools/github-text.sh CircleAround/arata $(BIN)/github-text
	$(GITLEAKS) dir $(GITLEAKS_FLAGS) $(BIN)/github-text
	$(GO) run ./tools/wordscan -patterns $(SENSITIVE_PATTERNS_FILE) -mode dir -dir $(BIN)/github-text -github-notes

clean:
	rm -rf $(BIN)
