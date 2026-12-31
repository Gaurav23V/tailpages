.PHONY: build test vet install

build:
	go build -o tailpages .

test:
	go test ./...

vet:
	go vet ./...

install: build
	install -Dm755 tailpages $(HOME)/.local/bin/tailpages
	install -Dm644 contrib/tailpages.service $(HOME)/.config/systemd/user/tailpages.service
