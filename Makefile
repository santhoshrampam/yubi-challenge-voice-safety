.PHONY: run test bench docker-build docker-run

run:
	python -m src.cli --calls 10000 --shards 8 --json-out artifacts/eval_report.json

test:
	python -m unittest discover -s tests -v

bench:
	python -m src.cli --calls 10000 --shards 8 --skip-tests --json-out artifacts/eval_report.json

docker-build:
	docker build -t yubi-voice-safety:1.0.0 .

docker-run: docker-build
	docker run --rm yubi-voice-safety:1.0.0
