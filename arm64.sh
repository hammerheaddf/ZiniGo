#!/bin/sh
set -e

GO111MODULE=on GOOS=linux GOARCH=arm64 go build -o ./built/Zinigo_Linux_ARM64 ./ZiniGo
