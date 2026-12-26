.PHONY: tools go-toolchain check lint test secrets go-check go-race go-fuzz build native-console hooks

tools:
	python3 tools/bootstrap-tools.py

go-toolchain:
	python3 tools/bootstrap-go.py

check:
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/go.sh .githooks/commit-msg .githooks/pre-commit
	PATH="$(CURDIR)/.tools/bin:$$PATH" .tools/bin/actionlint -config-file .github/actionlint.yaml .github/workflows/repository.yml

test:
	python3 -B ../tools/run_retained.py console-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

go-check: build
	@test -z "$$(sh tools/go.sh fmt ./...)"
	sh tools/go.sh vet ./...
	ARXWALL_CONSOLE_BINARY="$$(pwd)/.tools/build/arxwall-console" python3 -B ../tools/run_retained.py console-go-unit -- sh tools/go.sh test -count=1 ./...
	ARXWALL_CONSOLE_BINARY="$$(pwd)/.tools/build/arxwall-console" CGO_ENABLED=0 python3 -B ../tools/run_retained.py console-go-static -- sh tools/go.sh test -count=1 ./...
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 sh tools/go.sh build -trimpath -o .tools/build/go-smoke-openbsd-amd64 ./tools/go-smoke
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -buildvcs=false -o .tools/build/arxwall-console-openbsd-amd64 ./cmd/arxwall-console

build:
	@mkdir -p .tools/build
	sh tools/go.sh build -trimpath -o .tools/build/arxwall-console ./cmd/arxwall-console

go-race:
	python3 -B ../tools/run_retained.py console-go-race -- sh tools/go.sh test -race -count=1 ./...

go-fuzz:
	python3 -B ../tools/run_retained.py console-go-FuzzServiceCheckDocument -- sh tools/go.sh test ./internal/backend -run '^$$' -fuzz FuzzServiceCheckDocument -fuzztime 5s
	python3 -B ../tools/run_retained.py console-go-FuzzServiceDocument -- sh tools/go.sh test ./internal/backend -run '^$$' -fuzz FuzzServiceDocument -fuzztime 5s
	python3 -B ../tools/run_retained.py console-go-FuzzTrafficWindowSelectors -- sh tools/go.sh test ./internal/console -run '^$$' -fuzz FuzzTrafficWindowSelectors -fuzztime 5s
	python3 -B ../tools/run_retained.py console-go-FuzzContractSelectors -- sh tools/go.sh test ./internal/backend -run '^$$' -fuzz FuzzContractSelectors -fuzztime 5s
	python3 -B ../tools/run_retained.py console-go-FuzzHistorySelectors -- sh tools/go.sh test ./internal/backend -run '^$$' -fuzz FuzzHistorySelectors -fuzztime 5s
	python3 -B ../tools/run_retained.py console-go-FuzzHistoryDocument -- sh tools/go.sh test ./internal/backend -run '^$$' -fuzz FuzzHistoryDocument -fuzztime 5s
	python3 -B ../tools/run_retained.py console-go-FuzzPFDocument -- sh tools/go.sh test ./internal/backend -run '^$$' -fuzz FuzzPFDocument -fuzztime 5s
	python3 -B ../tools/run_retained.py console-go-FuzzRuleDocument -- sh tools/go.sh test ./internal/backend -run '^$$' -fuzz FuzzRuleDocument -fuzztime 5s

native-console:
	python3 tools/native-console.py

hooks:
	@echo "Install the shared repository hooks with make -C .. hooks" >&2
	@exit 1
