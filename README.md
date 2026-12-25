# secgate — Polyglot Container, Secret & API Security Scanner

[![CI](https://github.com/AzizGharbi07/secgate/actions/workflows/ci.yml/badge.svg)](https://github.com/AzizGharbi07/secgate/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)

Static and dynamic security gate written in Go (single static binary, goroutine worker pools) covering secret detection, Dockerfile/Compose hardening, and OWASP API Top 10 checks with native OASIS SARIF 2.1.0 output.

> **Status:** Milestone 1 (`v0.1.0`) — Repo skeleton, core domain models, secret redaction, `.secgate.yml` config, rule catalog, and CI pipeline.
