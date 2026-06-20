# ThreatLens developer tasks. Usage: `make <target>`.

PYTHON ?= python

.PHONY: help install test train scan demo lint clean docker

help:
	@echo "ThreatLens make targets:"
	@echo "  install   pip install -r requirements.txt"
	@echo "  test      run the pytest suite"
	@echo "  train     train the ML model on synthetic demo data"
	@echo "  scan      run a sample scan over data/sample_iocs.txt"
	@echo "  demo      train + scan (end-to-end smoke test)"
	@echo "  clean     remove caches, pyc, and generated reports"
	@echo "  docker    build the Docker image (threatlens:latest)"

install:
	$(PYTHON) -m pip install -r requirements.txt

test:
	$(PYTHON) -m pytest

train:
	$(PYTHON) threatlens.py --train

scan:
	$(PYTHON) threatlens.py --input data/sample_iocs.txt --report all

demo: train scan

clean:
	rm -rf __pycache__ */__pycache__ .pytest_cache
	rm -rf output/*.json output/*.csv output/*.html output/.cache
	rm -f ml/model.pkl ml/model_card.json

docker:
	docker build -t threatlens:latest .
