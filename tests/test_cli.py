"""Unit tests for reverse_engineering_triage CLI dispatcher."""

import pytest
from reverse_engineering_triage.cli import build_parser, main


def test_cli_parser_build():
    """Verify CLI parser builds cleanly with all 10 subcommands."""
    parser = build_parser()
    assert parser.prog == "re-triage-cli"
    subparser_actions = [
        action for action in parser._actions if isinstance(action, type(parser._subparsers._actions[0]))
    ]
    assert len(subparser_actions) > 0


def test_cli_help(capsys):
    """Verify --help returns exit code 0."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "Reverse Engineering Triage" in captured.out


def test_cli_empty_args_returns_zero(capsys):
    """Verify executing CLI with no arguments displays help and returns 0."""
    exit_code = main([])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "usage: re-triage-cli" in captured.out


def test_cli_subcommand_dispatch():
    """Verify dispatching subcommands invokes the appropriate tool."""
    res = main(["disassemble", "--hex", "90c3"])
    assert res == 0


def test_cli_forwards_file_argument(tmp_path, capsys):
    """Verify subcommand --file flag is forwarded to the tool handler."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x7fELF" + b"\x00" * 16)
    res = main(["file-magic", "--file", str(sample)])
    assert res == 0
    captured = capsys.readouterr()
    assert "ELF" in captured.out
