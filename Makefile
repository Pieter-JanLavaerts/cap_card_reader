# card_reader — EMV CAP tool
GO      ?= go
BIN     := cardreader
GOPATH_BIN := $(shell $(GO) env GOPATH)/bin
# Go lives under /usr/lib/golang/bin on this box; add it if `go` isn't on PATH.
export PATH := $(PATH):/usr/lib/golang/bin

.DEFAULT_GOAL := build

.PHONY: build
build: ## Compile the cardreader binary
	$(GO) build -o $(BIN) ./...

.PHONY: vet
vet: ## Run go vet
	$(GO) vet ./...

.PHONY: fmt
fmt: ## Format all Go sources
	$(GO) fmt ./...

.PHONY: tidy
tidy: ## Sync go.mod / go.sum
	$(GO) mod tidy

.PHONY: check
check: fmt vet build ## fmt + vet + build

# --- run targets (require the card in the reader) -------------------------
# `info` is the only target that leaves the card completely untouched.
# `discover` sends GPO, which increments the ATC by 1 on this card.
.PHONY: discover
discover: build ## Full card dump (GPO bumps the ATC by 1; no PIN used)
	./$(BIN) discover

.PHONY: info
info: build ## Reader + AID + ATC + PIN tries (truly read-only)
	./$(BIN) info

.PHONY: trace
trace: build ## discover with raw APDU tracing
	./$(BIN) -trace discover

# identify needs a PIN: `make identify PIN=1234`. Increments the ATC.
.PHONY: cap
cap: build ## Recompute a CAP code offline: make cap ARGS="-atc .. -ac .."
	./$(BIN) cap $(ARGS)

.PHONY: identify
identify: build ## Generate an 8-digit CAP code: make identify PIN=xxxx
	@test -n "$(PIN)" || { echo "usage: make identify PIN=<pin>"; exit 2; }
	./$(BIN) identify $(PIN)

.PHONY: install
install: build ## Install the binary into $(GOPATH)/bin
	install -Dm755 $(BIN) $(GOPATH_BIN)/$(BIN)

.PHONY: clean
clean: ## Remove the built binary
	rm -f $(BIN)

.PHONY: help
help: ## List targets
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n",$$1,$$2}'
