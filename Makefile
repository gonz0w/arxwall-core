.PHONY: tools go-toolchain check lint test secrets go-check hooks

tools:
	python3 tools/bootstrap-tools.py

go-toolchain:
	python3 tools/bootstrap-go.py

check:
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/go.sh .githooks/commit-msg .githooks/pre-commit
	.tools/bin/actionlint

test:
	.tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

go-check:
	@test -z "$$(sh tools/go.sh fmt ./...)"
	sh tools/go.sh vet ./...
	sh tools/go.sh test -count=1 ./...
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 sh tools/go.sh build -trimpath -o .tools/build/go-smoke-openbsd-amd64 ./tools/go-smoke

hooks:
	git config core.hooksPath .githooks
