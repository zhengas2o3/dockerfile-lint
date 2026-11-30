# dockerfile-lint

A zero-dependency static linter and security/best-practice analyzer for
`Dockerfile`s. It understands multi-stage builds, line continuations, and
input from stdin.

- Python 3.9+
- No third-party runtime dependencies
- Deterministic text and JSON output
- Exit statuses suitable for CI

## Requirements

Python 3.9 or newer. The tool uses only the Python standard library.

## Quick start

Run directly from the repository without installing:

```console
$ PYTHONPATH=. python3 -m dockerfile_lint.cli Dockerfile
Dockerfile:1: warning DL001: FROM image 'ubuntu:latest' uses the mutable ':latest' tag
Dockerfile:5: error DL002: Final stage has no USER; the container runs as root by default
```

Read from stdin:

```console
$ cat Dockerfile | PYTHONPATH=. python3 -m dockerfile_lint.cli -
```

After installing the package (for example with `pip install .`), use the
`dockerfile-lint` console script:

```console
$ dockerfile-lint Dockerfile
```

If no file is given, `Dockerfile` in the current directory is used. Multiple
files may be supplied; `-` may be used once for stdin.

## Command-line options

```text
usage: dockerfile-lint [-h] [--ignore IDS]
                       [--min-severity {info,warning,error}]
                       [--fail-on {info,warning,error}]
                       [--format {text,json}] [--list-rules] [--version]
                       [FILE ...]

--ignore IDS                  comma-separated rule IDs to suppress
--min-severity SEVERITY       minimum severity to report (default: info)
--fail-on SEVERITY            minimum severity that causes exit code 1
                              (default: warning)
--format {text,json}          output format (default: text)
--list-rules                  list rule IDs, severities, and titles
```

Examples:

```console
# Ignore style-only rules
dockerfile-lint --ignore DL005,DL011 Dockerfile

# Fail even on informational findings
dockerfile-lint --fail-on info Dockerfile

# Machine-readable output
dockerfile-lint --format json Dockerfile

# Show only errors, and fail only on errors
dockerfile-lint --min-severity error --fail-on error Dockerfile
```

`--min-severity` controls which findings are printed/returned. `--fail-on`
controls the failure threshold. A finding that is not reported cannot cause a
failure, so the effective threshold is the stricter of the two settings.

## Rules

| ID | Severity | Description |
| --- | --- | --- |
| `DL001` | warning | `FROM` uses `:latest` or omits an image tag. `scratch`, digest-pinned images, and references to earlier build stages are exempt. |
| `DL002` | error | The final stage has no `USER`, or its effective user is `root`/`0`. |
| `DL003` | error | `ENV` or `ARG` key looks like a secret (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, etc.) and has a non-empty value. Values are never printed. |
| `DL004` | warning | `ADD` is used for local files. URL sources and local tar archives that Docker extracts are exempt; prefer `COPY` otherwise. |
| `DL005` | info | Two or more consecutive `RUN` instructions in a stage can be combined into one layer. |
| `DL006` | warning | An `apt-get install` command lacks `--no-install-recommends` and/or cleanup of `/var/lib/apt/lists` in the same `RUN`. |
| `DL007` | warning | A `pip install` command lacks `--no-cache-dir`. |
| `DL008` | warning | `WORKDIR` uses a relative path. |
| `DL009` | error | `curl` or `wget` output is piped directly into `sh` or `bash`. |
| `DL010` | error | `EXPOSE` contains a port outside `1-65535` or an unsupported protocol (only `tcp` and `udp` are accepted). |
| `DL011` | info | The final stage has no `HEALTHCHECK`. |
| `DL012` | warning | `sudo` is used inside a `RUN` instruction. |

List the rules at any time:

```console
$ dockerfile-lint --list-rules
$ dockerfile-lint --list-rules --format json
```

## Exit status

| Code | Meaning |
| --- | --- |
| `0` | No findings at or above the effective failure threshold. |
| `1` | At least one finding at or above the effective failure threshold. |
| `2` | Usage error, unknown rule ID, or an unreadable input file. |

By default, warnings and errors fail the run; informational findings are shown
but do not fail it. Use `--fail-on` to change this.

## JSON output

`--format json` writes one object to stdout:

```json
{
  "findings": [
    {
      "file": "Dockerfile",
      "line": 1,
      "rule_id": "DL001",
      "severity": "warning",
      "message": "FROM image 'ubuntu:latest' uses the mutable ':latest' tag",
      "instruction": "FROM"
    }
  ],
  "summary": {
    "files": 1,
    "findings": 1,
    "info": 0,
    "warning": 1,
    "error": 0
  }
}
```

## Parsing behavior

- Instructions are case-insensitive and normalized to uppercase.
- Line numbers are 1-based and point to the first physical line of a logical
  instruction.
- Backslash line continuations are joined; the `# escape=` parser directive
  can select another escape character.
- Full-line comments and blank lines are ignored.
- Stages start at every `FROM`; `FROM image AS name` aliases are tracked so a
  later `FROM name` is not treated as an untagged external image.
- Rules that inspect only the final image (`DL002`, `DL011`) inspect the last
  stage.

The core API is also importable:

```python
from dockerfile_lint import lint, parse_dockerfile

document = parse_dockerfile("FROM alpine:3.19\nUSER app\n")
findings = lint("FROM alpine:3.19\nUSER app\n")
```

## Development

```console
$ python3 -m unittest discover -s tests -v
$ PYTHONPATH=. python3 -m dockerfile_lint.cli --help
```

## License

MIT. See [LICENSE](LICENSE).
