"""Tests for the dockerfile-lint parser, rules, and CLI."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from dockerfile_lint import RULES, __version__, lint, parse_dockerfile
from dockerfile_lint.cli import main


CLEAN_DOCKERFILE = """\
FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -r requirements.txt \\
    && useradd -m app
USER app
HEALTHCHECK CMD python -c "print('ok')"
EXPOSE 8000/tcp
CMD ["python", "app.py"]
"""


def findings_for(source, rule_id, **kwargs):
    return [
        finding
        for finding in lint(source, **kwargs)
        if finding.rule_id == rule_id
    ]


class ParserTests(unittest.TestCase):
    def test_instruction_line_numbers_and_continuations(self):
        source = (
            "# a comment\n"
            "FROM alpine:3.19 AS build\n"
            "\n"
            "RUN echo one \\\n"
            "    && echo two\n"
            "USER app\n"
        )
        document = parse_dockerfile(source)

        self.assertEqual(
            [instruction.command for instruction in document.instructions],
            ["FROM", "RUN", "USER"],
        )
        self.assertEqual(
            [instruction.line for instruction in document.instructions], [2, 4, 6]
        )
        self.assertEqual(document.instructions[1].args, "echo one     && echo two")
        self.assertEqual(document.stages[0].alias, "build")
        self.assertEqual(document.instructions[1].stage, 0)

    def test_multi_stage_boundaries(self):
        source = (
            "FROM golang:1.22 AS build\n"
            "WORKDIR /src\n"
            "RUN go build -o /out/app .\n"
            "\n"
            "FROM alpine:3.19\n"
            "COPY --from=build /out/app /app/app\n"
            "USER app\n"
        )
        document = parse_dockerfile(source, path="Example.Dockerfile")

        self.assertEqual(len(document.stages), 2)
        first, second = document.stages
        self.assertEqual(first.base_image, "golang:1.22")
        self.assertEqual(first.alias, "build")
        self.assertEqual(
            [instruction.command for instruction in first.instructions],
            ["WORKDIR", "RUN"],
        )
        self.assertEqual(second.base_image, "alpine:3.19")
        self.assertIsNone(second.alias)
        self.assertEqual(
            [instruction.command for instruction in second.instructions],
            ["COPY", "USER"],
        )
        self.assertEqual([instruction.stage for instruction in second.instructions], [1, 1])
        self.assertEqual(document.path, "Example.Dockerfile")

    def test_from_platform_flag(self):
        document = parse_dockerfile(
            "FROM --platform=linux/amd64 alpine:3.19 AS base\nUSER app\n"
        )
        self.assertEqual(document.stages[0].base_image, "alpine:3.19")
        self.assertEqual(document.stages[0].alias, "base")

    def test_custom_escape_directive(self):
        source = (
            "# escape=`\n"
            "FROM alpine:3.19\n"
            "RUN echo one `\n"
            "    && echo two\n"
            "USER app\n"
        )
        document = parse_dockerfile(source)
        self.assertEqual(document.escape, "`")
        self.assertEqual(document.instructions[1].line, 3)
        self.assertIn("echo two", document.instructions[1].args)

    def test_comments_inside_continuation_are_ignored(self):
        source = (
            "FROM alpine:3.19\n"
            "RUN echo one \\\n"
            "# explanation\n"
            "    && echo two\n"
            "USER app\n"
        )
        document = parse_dockerfile(source)
        run = document.instructions[1]
        self.assertEqual(run.line, 2)
        self.assertIn("echo one", run.args)
        self.assertIn("echo two", run.args)

    def test_empty_and_comment_only_dockerfile(self):
        document = parse_dockerfile("# comment\n\n")
        self.assertEqual(document.instructions, ())
        self.assertEqual(document.stages, ())


class RuleTests(unittest.TestCase):
    def test_dl001_unpinned_and_latest_images(self):
        source = (
            "FROM ubuntu\n"
            "FROM alpine:latest\n"
            "FROM scratch\n"
            "FROM ubuntu:22.04\n"
        )
        findings = findings_for(source, "DL001")
        self.assertEqual([finding.line for finding in findings], [1, 2])
        self.assertEqual({finding.severity for finding in findings}, {"warning"})

    def test_dl001_flags_empty_tag(self):
        self.assertEqual(
            [finding.line for finding in findings_for("FROM alpine:\nUSER app\n", "DL001")],
            [1],
        )

    def test_dl001_allows_digests_and_stage_references(self):
        digest = (
            "FROM alpine@sha256:0123456789abcdef\n"
            "USER app\n"
        )
        self.assertEqual(findings_for(digest, "DL001"), [])

        stage_reference = (
            "FROM golang:1.22 AS build\n"
            "RUN echo build\n"
            "FROM build AS final\n"
            "USER app\n"
        )
        self.assertEqual(findings_for(stage_reference, "DL001"), [])

    def test_dl002_missing_user_and_root_user(self):
        missing = "FROM alpine:3.19\nCMD [\"sh\"]\n"
        findings = findings_for(missing, "DL002")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 1)
        self.assertEqual(findings[0].severity, "error")

        root = "FROM alpine:3.19\nUSER root\nCMD [\"sh\"]\n"
        findings = findings_for(root, "DL002")
        self.assertEqual([finding.line for finding in findings], [2])

        uid_zero = "FROM alpine:3.19\nUSER 0:0\nCMD [\"sh\"]\n"
        self.assertEqual([finding.line for finding in findings_for(uid_zero, "DL002")], [2])

    def test_dl002_accepts_non_root_final_user_only(self):
        source = (
            "FROM alpine:3.19 AS build\n"
            "USER root\n"
            "FROM alpine:3.19\n"
            "USER app\n"
        )
        self.assertEqual(findings_for(source, "DL002"), [])

        root_then_app = (
            "FROM alpine:3.19\n"
            "USER root\n"
            "USER app\n"
        )
        self.assertEqual(findings_for(root_then_app, "DL002"), [])

    def test_dl002_checks_only_the_final_stage(self):
        source = (
            "FROM alpine:3.19 AS build\n"
            "USER app\n"
            "FROM alpine:3.19\n"
            "CMD [\"sh\"]\n"
        )
        findings = findings_for(source, "DL002")
        self.assertEqual([finding.line for finding in findings], [3])

    def test_dl003_detects_secrets_without_leaking_values(self):
        source = (
            "FROM alpine:3.19\n"
            "ENV DB_PASSWORD=supersecret\n"
            "ARG API_KEY=abc123\n"
            "ENV SECRET=\"\"\n"
            "ARG TOKEN\n"
            "ENV APP_NAME=hello\n"
            "ENV PRIVATE_KEY hunter2\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL003")
        self.assertEqual([finding.line for finding in findings], [2, 3, 7])
        self.assertEqual({finding.severity for finding in findings}, {"error"})
        combined_messages = " ".join(finding.message for finding in findings)
        for secret in ("supersecret", "abc123", "hunter2"):
            self.assertNotIn(secret, combined_messages)

    def test_dl003_handles_multiple_assignments(self):
        source = (
            "FROM alpine:3.19\n"
            "ENV PASSWORD=one OTHER=value SECRET=two\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL003")
        self.assertEqual(len(findings), 2)

    def test_dl004_flags_local_add(self):
        source = (
            "FROM alpine:3.19\n"
            "ADD app.py /app/\n"
            "ADD https://example.com/file.tar.gz /tmp/\n"
            "ADD rootfs.tar.gz /\n"
            "ADD --chown=app:app rootfs.tar.xz /\n"
            "ADD [\"app\", \"/opt/app\"]\n"
            "ADD [\"https://example.com/x\", \"/tmp/x\"]\n"
            "COPY app.py /app/\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL004")
        self.assertEqual([finding.line for finding in findings], [2, 6])
        self.assertEqual({finding.severity for finding in findings}, {"warning"})

    def test_dl005_consecutive_runs(self):
        source = (
            "FROM alpine:3.19\n"
            "RUN echo a\n"
            "RUN echo b\n"
            "RUN echo c\n"
            "ENV X=1\n"
            "RUN echo d\n"
            "ENV Y=2\n"
            "RUN echo e\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(findings[0].severity, "info")
        self.assertIn("3 consecutive RUN", findings[0].message)

    def test_dl005_does_not_cross_stage_boundaries(self):
        source = (
            "FROM alpine:3.19 AS first\n"
            "RUN echo a\n"
            "RUN echo b\n"
            "FROM alpine:3.19 AS second\n"
            "RUN echo c\n"
            "RUN echo d\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL005")
        self.assertEqual([finding.line for finding in findings], [3, 6])

    def test_dl006_requires_flag_and_cleanup(self):
        source = (
            "FROM alpine:3.19\n"
            "RUN apt-get install -y curl\n"
            "RUN apt-get install -y --no-install-recommends curl\n"
            "RUN apt-get install -y curl && rm -rf /var/lib/apt/lists/*\n"
            "RUN apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*\n"
            "RUN apt-get -y install --no-install-recommends curl \\\n"
            "    && rm -rf /var/lib/apt/lists/*\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL006")
        self.assertEqual([finding.line for finding in findings], [2, 3, 4])
        self.assertEqual({finding.severity for finding in findings}, {"warning"})

    def test_dl006_requires_cleanup_in_same_run(self):
        source = (
            "FROM alpine:3.19\n"
            "RUN apt-get install -y --no-install-recommends curl\n"
            "RUN rm -rf /var/lib/apt/lists/*\n"
            "USER app\n"
        )
        self.assertEqual(
            [finding.line for finding in findings_for(source, "DL006")], [2]
        )

    def test_dl007_requires_no_cache_dir(self):
        source = (
            "FROM python:3.12-slim\n"
            "RUN pip install requests\n"
            "RUN pip3 install --no-cache-dir requests\n"
            "RUN python -m pip install -r requirements.txt\n"
            "RUN python3.12 -m pip install --no-cache-dir -r requirements.txt\n"
            "RUN pip install \\\n"
            "    --no-cache-dir requests\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL007")
        self.assertEqual([finding.line for finding in findings], [2, 4])
        self.assertEqual({finding.severity for finding in findings}, {"warning"})

    def test_dl008_relative_workdir(self):
        source = (
            "FROM alpine:3.19\n"
            "WORKDIR /app\n"
            "WORKDIR app\n"
            "WORKDIR ./relative\n"
            "WORKDIR \"../up\"\n"
            "WORKDIR \"/quoted\"\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL008")
        self.assertEqual([finding.line for finding in findings], [3, 4, 5])
        self.assertEqual({finding.severity for finding in findings}, {"warning"})

    def test_dl008_accepts_windows_absolute_paths(self):
        source = (
            "FROM mcr.microsoft.com/windows/servercore:ltsc2022\n"
            "WORKDIR C:\\app\n"
            "WORKDIR C:/other\n"
            "USER ContainerUser\n"
        )
        self.assertEqual(findings_for(source, "DL008"), [])

    def test_dl009_pipe_to_shell(self):
        source = (
            "FROM alpine:3.19\n"
            "RUN curl -fsSL https://example.com/install.sh | sh\n"
            "RUN wget -qO- https://example.com/install.sh | bash -s --\n"
            "RUN curl -fsSL https://example.com/install.sh | /bin/bash\n"
            "RUN curl -fsSL https://example.com/install.sh | sudo -E bash\n"
            "RUN curl -fsSL https://example.com/install.sh -o /tmp/install.sh\n"
            "RUN echo \"curl x | grep bash\"\n"
            "RUN wget -qO- https://example.com/x | grep bash\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL009")
        self.assertEqual([finding.line for finding in findings], [2, 3, 4, 5])
        self.assertEqual({finding.severity for finding in findings}, {"error"})

    def test_dl010_invalid_ports_and_protocols(self):
        source = (
            "FROM alpine:3.19\n"
            "EXPOSE 80\n"
            "EXPOSE 443/tcp\n"
            "EXPOSE 53/udp 8080\n"
            "EXPOSE 80/TCP\n"
            "EXPOSE 0\n"
            "EXPOSE 65536\n"
            "EXPOSE 80/http\n"
            "EXPOSE 80/\n"
            "EXPOSE abc\n"
            "EXPOSE ${PORT}\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL010")
        self.assertEqual([finding.line for finding in findings], [6, 7, 8, 9, 10])
        self.assertEqual({finding.severity for finding in findings}, {"error"})

    def test_dl010_consolidates_invalid_tokens(self):
        source = "FROM alpine:3.19\nEXPOSE 80/http 70000\nUSER app\n"
        findings = findings_for(source, "DL010")
        self.assertEqual(len(findings), 1)
        self.assertIn("80/http", findings[0].message)
        self.assertIn("70000", findings[0].message)

    def test_dl011_missing_healthcheck_in_final_stage(self):
        source = "FROM alpine:3.19\nUSER app\n"
        findings = findings_for(source, "DL011")
        self.assertEqual([finding.line for finding in findings], [1])
        self.assertEqual(findings[0].severity, "info")

        with_healthcheck = (
            "FROM alpine:3.19\n"
            "USER app\n"
            "HEALTHCHECK CMD wget -q --spider http://localhost/ || exit 1\n"
        )
        self.assertEqual(findings_for(with_healthcheck, "DL011"), [])

    def test_dl011_ignores_healthcheck_in_earlier_stage(self):
        source = (
            "FROM alpine:3.19 AS build\n"
            "HEALTHCHECK CMD true\n"
            "FROM alpine:3.19\n"
            "USER app\n"
        )
        self.assertEqual(
            [finding.line for finding in findings_for(source, "DL011")], [3]
        )

    def test_dl012_sudo_in_run(self):
        source = (
            "FROM alpine:3.19\n"
            "RUN sudo apk add curl\n"
            "RUN echo sudoname\n"
            "RUN echo no\n"
            "USER app\n"
        )
        findings = findings_for(source, "DL012")
        self.assertEqual([finding.line for finding in findings], [2])
        self.assertEqual({finding.severity for finding in findings}, {"warning"})

    def test_rule_catalog(self):
        self.assertEqual(len(RULES), 12)
        self.assertEqual(len({rule.id for rule in RULES}), 12)
        self.assertEqual(
            [rule.id for rule in RULES], [f"DL{number:03d}" for number in range(1, 13)]
        )
        for rule in RULES:
            self.assertIn(rule.severity, {"info", "warning", "error"})

    def test_clean_dockerfile_has_no_findings(self):
        self.assertEqual(lint(CLEAN_DOCKERFILE), [])


class ApiTests(unittest.TestCase):
    def test_ignore_accepts_string_and_iterable(self):
        source = "FROM ubuntu:latest\nUSER app\n"
        self.assertEqual(
            {finding.rule_id for finding in lint(source, ignore="DL001,DL011")},
            set(),
        )
        self.assertEqual(
            {finding.rule_id for finding in lint(source, ignore={"DL001", "DL011"})},
            set(),
        )

    def test_min_severity_filters_findings(self):
        source = "FROM ubuntu:latest\nUSER app\n"
        findings = lint(source, min_severity="warning")
        self.assertEqual({finding.rule_id for finding in findings}, {"DL001"})
        self.assertEqual(lint(source, min_severity="error"), [])

    def test_invalid_min_severity_raises(self):
        with self.assertRaises(ValueError):
            lint("FROM alpine:3.19\n", min_severity="fatal")


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.directory = Path(self.temp_dir.name)

    def write_dockerfile(self, source, name="Dockerfile"):
        path = self.directory / name
        path.write_text(source, encoding="utf-8")
        return str(path)

    def run_cli(self, arguments, stdin=""):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("sys.stdin", io.StringIO(stdin)):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_clean_file_exits_zero_with_no_output(self):
        path = self.write_dockerfile(CLEAN_DOCKERFILE)
        code, stdout, stderr = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")

    def test_text_output_and_default_exit_code(self):
        path = self.write_dockerfile("FROM ubuntu:latest\nUSER app\n")
        code, stdout, stderr = self.run_cli([path])

        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        self.assertIn(f"{path}:1: warning DL001:", stdout)
        self.assertIn("DL011", stdout)
        self.assertEqual(len(stdout.splitlines()), 2)

    def test_info_only_findings_do_not_fail_by_default(self):
        path = self.write_dockerfile("FROM ubuntu:22.04\nUSER app\n")
        code, stdout, _ = self.run_cli([path])

        self.assertEqual(code, 0)
        self.assertIn("DL011", stdout)

    def test_fail_on_info(self):
        path = self.write_dockerfile("FROM ubuntu:22.04\nUSER app\n")
        code, _, _ = self.run_cli([path, "--fail-on", "info"])
        self.assertEqual(code, 1)

    def test_fail_on_error(self):
        path = self.write_dockerfile("FROM ubuntu:latest\nUSER app\n")
        code, _, _ = self.run_cli([path, "--fail-on", "error"])
        self.assertEqual(code, 0)

    def test_min_severity_filters_output_and_failure(self):
        path = self.write_dockerfile("FROM ubuntu:latest\nUSER app\n")
        code, stdout, _ = self.run_cli([path, "--min-severity", "warning"])
        self.assertEqual(code, 1)
        self.assertIn("DL001", stdout)
        self.assertNotIn("DL011", stdout)

        code, stdout, _ = self.run_cli([path, "--min-severity", "error"])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")

    def test_ignore_comma_separated_ids(self):
        path = self.write_dockerfile("FROM ubuntu:latest\nUSER app\n")
        code, stdout, stderr = self.run_cli(
            [path, "--ignore", "DL001,DL011"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")

    def test_json_output(self):
        path = self.write_dockerfile("FROM ubuntu:latest\nUSER app\n")
        code, stdout, stderr = self.run_cli([path, "--format", "json"])

        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["summary"]["files"], 1)
        self.assertEqual(payload["summary"]["findings"], 2)
        self.assertEqual(payload["summary"]["warning"], 1)
        self.assertEqual(payload["summary"]["info"], 1)
        self.assertEqual(
            [finding["rule_id"] for finding in payload["findings"]],
            ["DL001", "DL011"],
        )
        self.assertEqual(
            set(payload["findings"][0]),
            {"file", "line", "rule_id", "severity", "message", "instruction"},
        )

    def test_json_output_without_findings(self):
        path = self.write_dockerfile(CLEAN_DOCKERFILE)
        code, stdout, _ = self.run_cli([path, "--format", "json"])
        payload = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"]["findings"], 0)

    def test_stdin_input(self):
        code, stdout, stderr = self.run_cli(
            ["-"], stdin="FROM ubuntu:latest\nUSER app\n"
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        self.assertIn("-:1: warning DL001:", stdout)

    def test_multiple_files_json(self):
        first = self.write_dockerfile(
            "FROM ubuntu:latest\nUSER app\n", name="Dockerfile.one"
        )
        second = self.write_dockerfile(
            "FROM ubuntu:22.04\nUSER app\n", name="Dockerfile.two"
        )
        code, stdout, _ = self.run_cli([first, second, "--format", "json"])
        payload = json.loads(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["summary"]["files"], 2)
        self.assertEqual(payload["summary"]["findings"], 3)
        self.assertEqual(
            {finding["file"] for finding in payload["findings"]}, {first, second}
        )

    def test_list_rules(self):
        code, stdout, stderr = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        lines = stdout.splitlines()
        self.assertEqual(len(lines), 12)
        for rule in RULES:
            self.assertIn(rule.id, stdout)
            self.assertIn(rule.severity, stdout)

    def test_list_rules_json(self):
        code, stdout, _ = self.run_cli(["--list-rules", "--format", "json"])
        payload = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(len(payload), 12)
        self.assertEqual(payload[0], {
            "id": "DL001",
            "severity": "warning",
            "title": "FROM image is not pinned to an explicit tag",
        })

    def test_help(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as raised:
                main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        output = stdout.getvalue()
        self.assertIn("--ignore", output)
        self.assertIn("--min-severity", output)
        self.assertIn("--format", output)
        self.assertIn("--list-rules", output)

    def test_version(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as raised:
                main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn(__version__, stdout.getvalue())

    def test_missing_file_exits_two(self):
        missing = str(self.directory / "does-not-exist")
        code, stdout, stderr = self.run_cli([missing])
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("dockerfile-lint: error:", stderr)

    def test_default_dockerfile_path(self):
        self.write_dockerfile("FROM ubuntu:22.04\nUSER app\n")
        previous = os.getcwd()
        os.chdir(self.directory)
        try:
            code, stdout, _ = self.run_cli([])
        finally:
            os.chdir(previous)
        self.assertEqual(code, 0)
        self.assertIn("DL011", stdout)


if __name__ == "__main__":
    unittest.main()
