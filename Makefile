IMAGE  := cloudflare-toolkit:local
PYTHON := python3
BIN    := .venv/bin

.PHONY: demo test live-check schema-drift image smoke web clean

.venv: pyproject.toml requirements.txt requirements-dev.txt
	@$(PYTHON) -c 'import sys; sys.exit(sys.version_info < (3, 11))' || \
		{ echo "$(PYTHON) is older than 3.11; run make with PYTHON=python3.14 or similar"; exit 1; }
	$(PYTHON) -m venv .venv
	$(BIN)/pip install --quiet --disable-pip-version-check -r requirements-dev.txt -e .
	touch .venv

demo: .venv ## Every command against a fake API; no account or token needed
	PATH="$(CURDIR)/$(BIN):$$PATH" ./demo.sh

test: .venv
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/pytest -q

live-check: .venv ## Read-only look at one real domain: make live-check DOMAIN=example.com
	@$(BIN)/python tests/live_check.py "$$DOMAIN"

schema-drift: ## Compare the committed API schema with the latest one from Cloudflare
	$(PYTHON) tests/schema/extract.py --check

image:
	docker build -t $(IMAGE) .

smoke: image ## The container, with the options that README recommends, against the fake API
	./smoke-test.sh $(IMAGE)

web: image ## The purge page on http://localhost:8080, for this machine only
	docker run --rm --name cloudflare-toolkit -e CLOUDFLARE_API_TOKEN \
		-p 127.0.0.1:8080:8080 --read-only --cap-drop ALL --security-opt no-new-privileges $(IMAGE)

clean:
	rm -rf .venv
	docker image rm -f $(IMAGE)
