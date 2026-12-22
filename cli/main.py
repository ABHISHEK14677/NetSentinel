"""Backward-compatible entry point shim for `netsentinel.cli.main`."""

from netsentinel.cli.main import cli

if __name__ == "__main__":
    cli()
