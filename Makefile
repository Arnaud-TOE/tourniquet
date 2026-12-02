# Tourniquet — common tasks. Every published number is produced by one of these targets.
PY ?= python
GO ?= go

.PHONY: judge test lint data ledger check site

judge:            ## build the Coraza judge
	cd judge && CGO_ENABLED=0 $(GO) build -trimpath -o bin/judge . && CGO_ENABLED=0 $(GO) build -trimpath -o bin/gate ./gate

test: judge       ## Go + Python tests (Python integration tests use the real judge)
	cd judge && $(GO) vet ./... && $(GO) test ./...
	$(PY) -m pytest -q

lint:
	ruff check . && mypy tourniquet

data:             ## rebuild a pool from scratch (needs vendor/nuclei-templates; see docs/EVALUATION.md)
	$(PY) -m tourniquet.cli freeze-pool --name pool
	$(PY) -m tourniquet.cli make-twins --pool pool
	$(PY) -m tourniquet.cli fetch-inputs --pool pool
	$(PY) -m tourniquet.cli leak-log --pool pool
	$(PY) -m tourniquet.cli baseline --pool pool

ledger:           ## rebuild site/data/*.json from committed artifacts (offline)
	$(PY) -m tourniquet.cli build-ledger --pool pool
	$(PY) -m tourniquet.cli build-ledger --pool pool-b

check:            ## fail if the published ledgers do not match the committed artifacts
	$(PY) -m tourniquet.cli build-ledger --pool pool --check
	$(PY) -m tourniquet.cli build-ledger --pool pool-b --check

site: ledger      ## serve the static judging site locally
	$(PY) -m http.server 8765 --directory site

demo: judge       ## serve a frozen held-out patch through the gate proxy (count mode, then block mode)
	python -m tourniquet.cli demo --pool pool-c --cve CVE-2026-39938 --condition E5
