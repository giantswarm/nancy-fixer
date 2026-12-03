# Ignore cleanup

At the end of a successful run, `nancy-fixer` removes expired entries from `.nancy-ignore`. Active entries, including permanent exclusions without `until=`, are kept by default. Comments, blank lines, and the final line of a file without a trailing newline are preserved when the file is rewritten. `.nancy-ignore.generated` is never changed. A scan that audited no package leaves `.nancy-ignore` unchanged.

To also remove active entries that no scanned vulnerability matched, use:

```sh
nancy-fixer fix --prune-unused-ignores
```

This option requires the same package selection as every CI scan that uses the file. `nancy-fixer` runs `go list -json -deps ./...` and inherits `GOOS`, `GOARCH`, `CGO_ENABLED`, and build flags from its environment. A macOS scan cannot establish that an exclusion for a Linux-only dependency is unused. CI that scans the entire module graph with `go list -json -m all` also covers modules the fixer does not scan. Keep the default expiry-only cleanup when these selections differ.

Unused-entry pruning requires a report for every audited package, no invalid packages, and at least one active `.nancy-ignore` entry matched by the final scan. An empty match set or an incomplete report leaves active entries unchanged. Matches in `.nancy-ignore.generated` alone do not enable pruning. These checks detect some degraded scans; pruning still relies on the vulnerability data Nancy returns.

Nancy accepts `CVE-2022-29153 until=2099-12-01`, `CVE-2022-29153until=2099-12-01`, and permanent entries such as `CVE-2022-29153 # accepted exception`. The fixer preserves matched entries in all these forms. An `until=` inside a comment does not set an expiration date. When another vulnerability requires rewriting the file, these entries are preserved as well.

The summary lists entries removed by the final cleanup. Expired entries and entries removed through the explicit pruning option share that list.
