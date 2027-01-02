# pqbench — convenience targets. Everything runs inside WSL2; nothing here touches Windows.
# Rust is always built as the invoking user (cargo lives in ~/.cargo/bin, which is not on sudo's secure_path).

PYTHON     ?= .venv/bin/python
PYTEST     ?= .venv/bin/pytest
# Interpreter that creates .venv: must be >= 3.11 (Ubuntu 22.04's python3 is 3.10 -> make venv SYS_PYTHON=python3.11)
SYS_PYTHON ?= python3
CARGO_HOME ?= $(HOME)/.cargo
CORE_DIR    = pqbench-core
CORE_BIN    = $(CORE_DIR)/target/release/pqbench-core
DB         ?= results.db
RUN_ID     ?= 1
OUT        ?= figures
CONFIG     ?= sweep.yaml
PORT       ?= 8787

BPF_SRC     = bpf/pqtc.bpf.c
BPF_OBJ     = bpf/build/pqtc.bpf.o
BPF_OBJ_L3  = bpf/build/pqtc_l3.bpf.o

.PHONY: help venv build-core bpf bpf-l3 test-core certs test check-env check-env-full smoke sweep sweep-dry-run analyse analyze list-runs watch watch-demo clean

help:
	@echo "make venv           create .venv with SYS_PYTHON=$(SYS_PYTHON) (>= 3.11 required) and install pqbench (editable) with test deps"
	@echo "make build-core     cargo build --release the Rust core (several minutes the first time)"
	@echo "make bpf            clang -target bpf the tc programs of the ack_hold arm and the forced-drop cells (Linux; needs clang + libbpf-dev)"
	@echo "make test-core      cargo test + clippy -D warnings + fmt --check"
	@echo "make certs          pqbench generate-certs (needs build-core)"
	@echo "make test           pytest"
	@echo "make check-env      environment report (no root); prints the sudo commands for the root checks"
	@echo "make check-env-full root-only netem gate + namespace self-test (asks for your password)"
	@echo "make smoke          30-trial end-to-end smoke sweep + figures (asks for your password)"
	@echo "make sweep          full sweep from CONFIG=$(CONFIG) into DB=$(DB) (asks for your password)"
	@echo "make sweep-dry-run  plan size + duration estimate, no root"
	@echo "make analyse        figures for RUN_ID=$(RUN_ID) from DB=$(DB) into OUT=$(OUT)"
	@echo "make list-runs      runs stored in DB=$(DB)"
	@echo "make watch          live read-only dashboard for DB=$(DB) on http://127.0.0.1:$(PORT) (no root)"
	@echo "make watch-demo     the same dashboard filled by a synthetic run (no root, no sweep)"

venv:
	test -x $(PYTHON) || $(SYS_PYTHON) -m venv .venv
	$(PYTHON) -m pip install -e '.[test]'

build-core:
	export PATH="$(CARGO_HOME)/bin:$$PATH"; cd $(CORE_DIR) && cargo build --release
	@ls -l $(CORE_BIN)

bpf: $(BPF_OBJ)

# the same programs for an L3 device without a link-layer header (a TUN such as tailscale0)
bpf-l3: $(BPF_OBJ_L3)

$(BPF_OBJ_L3): $(BPF_SRC)
	mkdir -p $(dir $(BPF_OBJ_L3))
	clang -O2 -g -Wall -Werror -target bpf -DPQTC_L3 -I/usr/include/$$(uname -m)-linux-gnu -c $(BPF_SRC) -o $(BPF_OBJ_L3)

$(BPF_OBJ): $(BPF_SRC)
	mkdir -p $(dir $(BPF_OBJ))
	clang -O2 -g -Wall -Werror -target bpf -I/usr/include/$$(uname -m)-linux-gnu -c $(BPF_SRC) -o $(BPF_OBJ)

test-core:
	export PATH="$(CARGO_HOME)/bin:$$PATH"; cd $(CORE_DIR) && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check

certs:
	$(PYTHON) -m pqbench generate-certs

test:
	$(PYTEST)

check-env:
	$(PYTHON) -m pqbench check-env

check-env-full:
	sudo env PYTHONUNBUFFERED=1 $(abspath $(PYTHON)) -m pqbench check-env --full

smoke:
	$(PYTHON) -m pqbench smoke

sweep:
	$(PYTHON) -m pqbench sweep --config $(CONFIG) --db $(DB)

sweep-dry-run:
	$(PYTHON) -m pqbench sweep --config $(CONFIG) --db $(DB) --dry-run

analyse:
	$(PYTHON) -m pqbench analyse --run-id $(RUN_ID) --db $(DB) --out $(OUT)

analyze: analyse

list-runs:
	$(PYTHON) -m pqbench list-runs --db $(DB)

watch:
	$(PYTHON) -m pqbench watch --db $(DB) --port $(PORT)

# Bind every interface so other devices can reach it. On Windows this still needs
# scripts/wsl-expose.ps1 in an elevated PowerShell (see docs/SETUP-WSL.md, section 14.3). The JSON API
# is unauthenticated, so use this only on a trusted network.
watch-lan:
	$(PYTHON) -m pqbench watch --db $(DB) --port $(PORT) --host 0.0.0.0

watch-demo:
	$(PYTHON) -m pqbench watch --demo --port $(PORT)

clean:
	rm -rf figures runs smoke.db smoke.db.calibration.json .pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	@echo "kept: results.db, fixtures/certs, pqbench-core/target (run 'cargo clean' in $(CORE_DIR) to drop the Rust build)"
