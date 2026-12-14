SHELL := /bin/bash
.PHONY: preflight setup-cluster smoke chain-deploy app-deploy test-chain test-normal test-attack reset-lab check git-status collect-events test-detector test-detection-integration evaluate-smoke evaluate report test-defense test-defense-repeat report-defense verify-final

preflight:
	./scripts/preflight.sh

setup-cluster:
	./scripts/setup-cluster.sh

smoke:
	./scripts/smoke-test.sh

chain-deploy:
	./scripts/chain-deploy.sh

app-deploy:
	./scripts/app-deploy.sh

test-chain:
	./scripts/forge.sh test --quiet
	./scripts/with-rpc.sh .venv/bin/python scripts/chain.py verify

test-normal: reset-lab
	./scripts/check-web-boundary.sh
	./scripts/with-apps.sh .venv/bin/python scripts/test-normal.py
	.venv/bin/python scripts/check-secret-exposure.py

test-attack:
	.venv/bin/python scripts/test-attack.py
	.venv/bin/python scripts/check-secret-exposure.py

reset-lab:
	./scripts/reset-lab.sh

check:
	bash -n scripts/*.sh
	python3 -m compileall -q scripts tests detector evaluation defense
	@if [ -x .venv/bin/python ]; then .venv/bin/python -m pytest -q; .venv/bin/python -c 'import fastapi, web3, yaml'; fi
	@if [ -x .venv/bin/ruff ]; then .venv/bin/ruff check scripts tests services detector evaluation defense; fi
	@./scripts/check-config.sh

collect-events:
	@test -n "$(EPISODE_ID)" -a -n "$(START)" -a -n "$(END)" || { echo 'Set EPISODE_ID, START and END UTC timestamps' >&2; exit 2; }
	./scripts/with-rpc.sh .venv/bin/python -m evaluation.collect "$(EPISODE_ID)" "$(START)" "$(END)"

test-detector:
	.venv/bin/python -m pytest -q tests/test_detector.py

test-detection-integration:
	.venv/bin/python -m evaluation.run --cp3

evaluate-smoke:
	.venv/bin/python -m evaluation.run --smoke

evaluate:
	.venv/bin/python -m evaluation.run --evaluate

report:
	.venv/bin/python -m evaluation.report

test-defense:
	.venv/bin/python -m defense.run

test-defense-repeat:
	.venv/bin/python -m defense.run --repeat 2

report-defense:
	.venv/bin/python -m defense.report

verify-final:
	$(MAKE) check
	./scripts/forge.sh test --quiet
	.venv/bin/python scripts/verify-final.py
	.venv/bin/python scripts/check-secret-exposure.py
	$(MAKE) git-status

git-status:
	@git branch --show-current
	@git status --short
	@git log -1 --format='%h %s' 2>/dev/null || true
	@git remote -v
	@git status -sb
