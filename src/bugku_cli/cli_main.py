"""Standalone entrypoint for bugku.exe."""

from __future__ import annotations

from bugku_cli.cli import app


def main() -> None:
    app()


if __name__ == "__main__":
    main()
