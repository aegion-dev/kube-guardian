# kguardian-scan

Scans an image for vulnerabilities with [Grype](https://github.com/anchore/grype), for example in CI, and exits with a
code that says whether it may be deployed. It needs no cluster and no kguardian installation.

```bash
kguardian-scan ghcr.io/example/app:1.2.3 --fail-on high
```

As a GitHub Action:

```yaml
- uses: kguardian-dev/kguardian/scan@scan/v0.1.0
  with:
    image: ghcr.io/example/app:1.2.3
    fail-on: high
```

All options, the exit codes, and how to list the scans in kguardian are in
[the docs](https://docs.kguardian.dev/guides/scan-images-in-ci).

## Development

```bash
go vet ./... && go test ./...
go build -o kguardian-scan .
```

`action.yml` is the action and `install.sh` downloads a release for it. CI runs the action with the program it just built
(`.github/workflows/scan-test.yaml`), so a change is tested before there is a release to download.
