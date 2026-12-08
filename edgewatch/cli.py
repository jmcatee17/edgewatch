"""Command line: `edgewatch <command>`. Run `edgewatch -h` for the list.

Parsing lives in commands/parser.py and the handlers in commands/ (one module per area);
this module wires them together.
"""
from __future__ import annotations

import logging

from .commands import assistant, data, intel, lifecycle, models, operations, responsible
from .commands.parser import build_parser
from .changelog import backfill
from .db import init_db

COMMANDS = {**data.COMMANDS, **models.COMMANDS, **lifecycle.COMMANDS,
            **operations.COMMANDS, **responsible.COMMANDS, **assistant.COMMANDS, **intel.COMMANDS}

# Per-request lines from HTTP clients and model hubs, hidden unless --verbose.
NOISY = ("httpx", "huggingface_hub", "sentence_transformers", "trafilatura", "openai.agents")


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    if not verbose:
        for noisy in NOISY:
            logging.getLogger(noisy).setLevel(logging.WARNING)


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose)
    if args.cmd != "serve":
        init_db()
        backfill()   # log a freeze made before the change log existed
    COMMANDS[args.cmd](args)


if __name__ == "__main__":
    main()
