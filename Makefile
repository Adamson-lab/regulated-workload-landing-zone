export PYTHONPATH := engine

.PHONY: test demo crosswalk diagrams examples fmt

test:
	pytest -q

demo:
	python -m rlz demo --out out

examples:
	python scripts/gen_examples.py

crosswalk:
	python -m rlz crosswalk --out docs/crosswalk.md
	python -m rlz scope --topology examples/topology.yaml --md docs/scope-report.md
	python -m rlz scope --topology examples/topology-drift.yaml --md docs/scope-report-drift.md

diagrams:
	python scripts/render_diagrams.py

fmt:
	terraform fmt -recursive terraform
