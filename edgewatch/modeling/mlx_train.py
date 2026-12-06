"""Run `mlx_lm lora` training in its own process.

A separate process, so the several GB of training memory go back to the system when
it ends. This is the project's only subprocess call, kept in this one module on purpose:
the command is a fixed argument list (this Python, `-m mlx_lm lora -c <config we wrote>`),
no shell, no outside input. It is acknowledged in `.topos.toml` ([[secure.allow]]).
"""
from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
from pathlib import Path

log = logging.getLogger(__name__)

# MLX tries to load an MPI library for multi-machine training. Anaconda ships MPICH,
# which MLX rejects ("MLX requires Open MPI but this is MPICH") and the run dies.
# We never train across machines, so point MLX at a library name that doesn't
# exist: it then runs single-process, as on any Mac without MPI installed.
NO_MPI = "edgewatch-no-mpi"

_PROGRESS = re.compile(r"Iter \d+|Trainable parameters|Loading|Saved")
_FAILURE = re.compile(r"Error|error:|Traceback|raise |Exception|Killed|memory")


def _relay(lines, log_path: Path) -> list[str]:
    """Copy the child's output to `log_path`, echo progress lines, return the last 60."""
    tail: list[str] = []
    with open(log_path, "w") as f:
        for line in lines:
            f.write(line)
            line = line.rstrip()
            tail = (tail + [line])[-60:]
            if _PROGRESS.search(line):
                log.info("mlx: %s", line)
    return tail


def _failure_message(returncode: int, log_path: Path, tail: list[str]) -> str:
    # Lead with the lines that explain the failure, not just the last few.
    key = [line for line in tail if _FAILURE.search(line)]
    return (f"mlx_lm lora failed (exit {returncode}); full log: {log_path}\n"
            + "\n".join((key[-15:] + ["..."] if key else []) + tail[-20:]))


def run_lora(config_path: Path) -> None:
    """Train with mlx-lm's LoRA command; output goes to training.log next to the config."""
    cmd = [sys.executable, "-m", "mlx_lm", "lora", "-c", str(config_path)]
    env = {**os.environ, "MLX_MPI_LIBNAME": os.environ.get("MLX_MPI_LIBNAME", NO_MPI),
           "PYTHONUNBUFFERED": "1"}
    log_path = config_path.parent / "training.log"
    log.info("running: %s  (full output: %s)", " ".join(cmd), log_path)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            bufsize=1, env=env)
    tail = _relay(proc.stdout, log_path)
    if proc.wait() != 0:
        raise RuntimeError(_failure_message(proc.returncode, log_path, tail))
