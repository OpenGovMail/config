.PHONY: build run test vet clean docker-build

BINARY_NAME=clamav-exporter
DOCKER_IMAGE=opengovmail-clamav-exporter

build:
	go build -o $(BINARY_NAME) main.go

run:
	go run main.go

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY_NAME)

docker-build:
	docker build -t $(DOCKER_IMAGE) .
