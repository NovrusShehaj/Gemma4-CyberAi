# Convenience targets for the pre-registered exp-003 run.
# Canonical command: python scripts/run_exp_003.py
# Checklist: experiments/exp-003-gemma3-4b-mlxlora-r16-sftv03/CHECKLIST.md

PYTHON ?= python3

.PHONY: exp-003 exp-003-gates exp-003-dry-run

exp-003:
	$(PYTHON) scripts/run_exp_003.py

exp-003-gates:
	$(PYTHON) scripts/run_exp_003.py --stage gates

exp-003-dry-run:
	$(PYTHON) scripts/run_exp_003.py --dry-run
