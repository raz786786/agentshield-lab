"""Allow `python -m agentshield ...` execution."""

from agentshield.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
