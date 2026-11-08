"""Track B: a generative LLM fine-tuned with LoRA (Apple MLX, via mlx-lm).

The model reads the same day-one text as the encoder (modeling/text.py),
framed as a chat question, and is trained to answer "Yes" or "No":

    system:    You are a vulnerability intelligence analyst ...
    user:      <day-one facts>  Question: will CISA add this to KEV within 30 days?
    assistant: Yes | No

Only the answer token is trained on (mask_prompt). The score is the model's
preference for "Yes" over "No" at the answer position:

    log-odds = logit("Yes") - logit("No")      (+ prior correction)
    score    = sigmoid(log-odds)

LoRA trains small low-rank adapter matrices on the top `num_layers` layers;
the 4-bit base weights stay frozen, so a 3B model trains in a few GB.

Choices made before looking at validation, mirroring the encoder:
* Class balance by sampling: `pos_share` of training examples are exploited CVEs.
* Checkpoint choice on the DEV slice (last `dev_months` of training), never on validation.
* Prior correction of the log-odds, so probabilities reflect the real base rate.

Training runs `mlx_lm lora` in a subprocess (its own process, so the training
memory is released afterwards); scoring loads the base model + best adapter.
Install with `pip install -e ".[llm]"`.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import ROOT, settings
from .data import fit_dev_split, prior_shift, sampling_probs
from .metrics import average_precision
from .text import build_text

log = logging.getLogger(__name__)

# MLX tries to load an MPI library for multi-machine training. Anaconda ships MPICH,
# which MLX rejects ("MLX requires Open MPI but this is MPICH") and the run dies.
# We never train across machines, so point MLX at a library name that doesn't
# exist: it then runs single-process, as on any Mac without MPI installed.
NO_MPI = "edgewatch-no-mpi"
os.environ.setdefault("MLX_MPI_LIBNAME", NO_MPI)

DEFAULT_LLM = "mlx-community/Llama-3.2-3B-Instruct-4bit"
SYSTEM = ("You are a vulnerability intelligence analyst. You assess newly published "
          "vulnerabilities in internet-facing edge devices such as firewalls, VPN gateways and routers.")


def question(window: int) -> str:
    return (f"Question: Will CISA add this vulnerability to its Known Exploited Vulnerabilities "
            f"catalog within {window} days of publication? Answer Yes or No.")


def messages(row, window: int, max_desc_chars: int = 1500, answer: str | None = None) -> list[dict]:
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": build_text(row, max_desc_chars) + "\n\n" + question(window)}]
    if answer is not None:
        msgs.append({"role": "assistant", "content": answer})
    return msgs


class LLMModel:
    family, probabilistic = "llm", True
    core_only = True     # only graded rows are scored: LLM inference is the slow part

    def __init__(self, name: str = "llm", base: str = DEFAULT_LLM, iters: int = 600, batch_size: int = 4,
                 lr: float = 1e-4, rank: int = 8, scale: float = 20.0, dropout: float = 0.0,
                 num_layers: int = 16, max_seq_len: int = 768, pos_share: float = 0.2,
                 dev_months: int = 3, checkpoints: int = 3, dev_negatives: int = 400,
                 train_from: str | None = None, seed: int = 0, limit: int | None = None,
                 grad_checkpoint: bool = False, score_batch: int = 8, out_dir: Path | None = None,
                 reuse: str | Path | None = None):
        self.name = name
        self.params = {"base": base, "iters": iters, "batch_size": batch_size, "lr": lr, "rank": rank,
                       "scale": scale, "dropout": dropout, "num_layers": num_layers, "max_seq_len": max_seq_len,
                       "pos_share": pos_share, "dev_months": dev_months, "checkpoints": checkpoints,
                       "dev_negatives": dev_negatives, "train_from": train_from, "seed": seed, "limit": limit,
                       "window": settings.primary_window}
        self.base, self.iters, self.batch_size, self.lr = base, iters, batch_size, lr
        self.rank, self.scale, self.dropout, self.num_layers = rank, scale, dropout, num_layers
        self.max_seq_len, self.pos_share, self.dev_months = max_seq_len, pos_share, dev_months
        self.checkpoints, self.dev_negatives, self.train_from = checkpoints, dev_negatives, train_from
        self.seed, self.limit, self.grad_checkpoint, self.score_batch = seed, limit, grad_checkpoint, score_batch
        self.window = settings.primary_window
        self.out_dir = Path(out_dir or ROOT / "models")
        self.train_log: list[dict] = []
        self.logit_shift = 0.0
        self._loaded = None          # (model, tokenizer, yes_id, no_id) for the active adapter
        self.reuse = Path(reuse) if reuse else None   # earlier work folder: skip training, re-pick checkpoint

    # ------------------------------------------------------------------ data files

    def _write_data(self, fit_df: pd.DataFrame, dev_df: pd.DataFrame, data_dir: Path) -> None:
        rng = np.random.default_rng(self.seed)
        data_dir.mkdir(parents=True, exist_ok=True)
        y = fit_df["label"].to_numpy(float)
        w = fit_df["sample_weight"].to_numpy(float)
        draws = rng.choice(len(fit_df), size=self.iters * self.batch_size, replace=True,
                           p=sampling_probs(y, w, self.pos_share))
        rows = fit_df.to_dict("records")
        with open(data_dir / "train.jsonl", "w") as f:
            for i in draws:
                r = rows[i]
                f.write(json.dumps({"messages": messages(r, self.window, answer="Yes" if r["label"] == 1 else "No")}) + "\n")
        # mlx-lm reports a loss on valid.jsonl; a small slice of dev is enough for that.
        sample = pd.concat([dev_df[dev_df.label == 1],
                            dev_df[dev_df.label == 0].sample(min(100, int((dev_df.label == 0).sum())), random_state=self.seed)])
        with open(data_dir / "valid.jsonl", "w") as f:
            for r in sample.to_dict("records"):
                f.write(json.dumps({"messages": messages(r, self.window, answer="Yes" if r["label"] == 1 else "No")}) + "\n")

    def _config(self, data_dir: Path, adapter_dir: Path) -> dict:
        return {
            "model": self.base, "train": True, "data": str(data_dir), "fine_tune_type": "lora",
            "optimizer": "adamw", "seed": self.seed, "num_layers": self.num_layers,
            "batch_size": self.batch_size, "iters": self.iters, "learning_rate": self.lr,
            "val_batches": -1, "steps_per_report": 10, "steps_per_eval": self.iters,
            "save_every": max(1, self.iters // self.checkpoints), "adapter_path": str(adapter_dir),
            "max_seq_length": self.max_seq_len, "mask_prompt": True, "grad_checkpoint": self.grad_checkpoint,
            "lora_parameters": {"rank": self.rank, "scale": self.scale, "dropout": self.dropout},
        }

    # ------------------------------------------------------------------ training

    def _train_subprocess(self, config_path: Path) -> None:
        cmd = [sys.executable, "-m", "mlx_lm", "lora", "-c", str(config_path)]
        env = {**os.environ, "MLX_MPI_LIBNAME": os.environ.get("MLX_MPI_LIBNAME", NO_MPI),
               "PYTHONUNBUFFERED": "1"}
        log_path = config_path.parent / "training.log"
        log.info("running: %s  (full output: %s)", " ".join(cmd), log_path)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                bufsize=1, env=env)
        tail: list[str] = []
        with open(log_path, "w") as f:
            for line in proc.stdout:
                f.write(line)
                line = line.rstrip()
                tail = (tail + [line])[-60:]
                if re.search(r"Iter \d+|Trainable parameters|Loading|Saved", line):
                    log.info("mlx: %s", line)
        if proc.wait() != 0:
            # Lead with the lines that explain the failure, not just the last few.
            key = [l for l in tail if re.search(r"Error|error:|Traceback|raise |Exception|Killed|memory", l)]
            raise RuntimeError(f"mlx_lm lora failed (exit {proc.returncode}); full log: {log_path}\n"
                               + "\n".join((key[-15:] + ["..."] if key else []) + tail[-20:]))

    def fit(self, train: pd.DataFrame) -> "LLMModel":
        try:
            import mlx_lm  # noqa: F401
        except ImportError as exc:
            raise RuntimeError('mlx-lm is not installed: pip install -e ".[llm]"') from exc
        t0 = time.time()
        fit_df, dev_df = fit_dev_split(train, self.dev_months, self.train_from, self.limit, self.seed)
        y, w = fit_df["label"].to_numpy(float), fit_df["sample_weight"].to_numpy(float)
        self.logit_shift = prior_shift(y, w, self.pos_share)
        log.info("llm: %s | fit %d rows (%d exploited), dev %d rows (%d exploited) | %d iters x batch %d",
                 self.base, len(fit_df), int(y.sum()), len(dev_df), int(dev_df.label.sum()),
                 self.iters, self.batch_size)

        if self.reuse:
            # Same seed and data -> same fit/dev split and prior shift as the original run.
            self.work_dir = self.reuse
            adapter_dir = self.work_dir / "adapters"
            if not adapter_dir.is_dir():
                raise RuntimeError(f"no adapters/ folder in {self.work_dir}")
            log.info("reusing checkpoints in %s (no training)", adapter_dir)
        else:
            self.work_dir = self.out_dir / f"{self.name}-{time.strftime('%Y%m%d-%H%M%S')}"
            data_dir, adapter_dir = self.work_dir / "data", self.work_dir / "adapters"
            self._write_data(fit_df, dev_df, data_dir)
            config_path = self.work_dir / "lora_config.json"   # JSON is valid YAML, which mlx-lm reads
            config_path.write_text(json.dumps(self._config(data_dir, adapter_dir), indent=2))
            self._train_subprocess(config_path)

        # Checkpoint choice on the dev slice: all exploited dev CVEs + sampled others.
        rng = np.random.default_rng(self.seed)
        neg = dev_df[dev_df.label == 0]
        dev_eval = pd.concat([dev_df[dev_df.label == 1],
                              neg.iloc[rng.choice(len(neg), min(self.dev_negatives, len(neg)), replace=False)]])
        ckpts = sorted(adapter_dir.glob("*_adapters.safetensors")) or [adapter_dir / "adapters.safetensors"]
        best = (-1.0, None)
        for ck in ckpts:
            it = int(ck.name.split("_")[0]) if ck.name[0].isdigit() else self.iters
            self._use_adapter(adapter_dir, ck)
            odds = self._log_odds(dev_eval)
            if not np.isfinite(odds).all():
                # Training blew up (loss went to NaN) before this checkpoint: unusable.
                log.warning("checkpoint iter %d: scores are NaN (training diverged) - skipped", it)
                self.train_log.append({"iter": it, "dev_avg_precision": None, "diverged": True})
                continue
            ap = average_precision(odds, dev_eval["label"].to_numpy(float)) or 0.0
            self.train_log.append({"iter": it, "dev_avg_precision": ap})
            log.info("checkpoint iter %d: dev average precision %.3f", it, ap)
            if ap > best[0]:
                best = (ap, ck)
        if best[1] is None:
            raise RuntimeError("every checkpoint diverged (NaN); retry with a lower --lr")
        self.best_dir = self.work_dir / "best"
        self.best_dir.mkdir(exist_ok=True)
        shutil.copy(adapter_dir / "adapter_config.json", self.best_dir / "adapter_config.json")
        shutil.copy(best[1], self.best_dir / "adapters.safetensors")
        self._use_adapter(self.best_dir, self.best_dir / "adapters.safetensors")
        self.params["best_iter"] = int(best[1].name.split("_")[0]) if best[1].name[0].isdigit() else self.iters
        self.params["logit_shift"] = self.logit_shift
        self.params["minutes"] = round((time.time() - t0) / 60, 1)
        return self

    # ------------------------------------------------------------------ scoring

    def _use_adapter(self, adapter_dir: Path, weights: Path) -> None:
        """Load base + the given adapter weights (copied into place as adapters.safetensors)."""
        from mlx_lm import load
        target = adapter_dir / "adapters.safetensors"
        if weights != target:
            shutil.copy(weights, target)
        model, tok = load(self.base, adapter_path=str(adapter_dir))
        yes = tok.encode("Yes", add_special_tokens=False)
        no = tok.encode("No", add_special_tokens=False)
        if not yes or not no or yes[0] == no[0]:
            raise RuntimeError("tokenizer can't separate 'Yes' and 'No'")
        self._loaded = (model, tok, yes[0], no[0])

    def _prompt_ids(self, tok, row) -> list[int]:
        # Exactly the prompt mlx-lm trained on: messages[:-1] + generation prompt.
        ids = tok.apply_chat_template(messages(row, self.window), add_generation_prompt=True, return_dict=False)
        return list(ids)[-self.max_seq_len:]

    def _log_odds(self, df: pd.DataFrame) -> np.ndarray:
        import mlx.core as mx
        model, tok, yes, no = self._loaded
        prompts = [self._prompt_ids(tok, r) for r in df.to_dict("records")]
        out = np.empty(len(prompts))
        order = np.argsort([len(p) for p in prompts], kind="stable")
        for i in range(0, len(order), self.score_batch):
            idx = order[i:i + self.score_batch]
            lens = [len(prompts[j]) for j in idx]
            # Right padding is safe: causal attention never looks at later positions.
            batch = mx.array([prompts[j] + [0] * (max(lens) - len(prompts[j])) for j in idx])
            logits = model(batch)
            last = logits[mx.arange(len(idx)), mx.array(lens) - 1].astype(mx.float32)
            # Subtract in float32: in bfloat16 the Yes-No gap rounds to a handful of
            # values, which turns small differences between CVEs into ties.
            diff = last[:, yes] - last[:, no]
            out[idx] = np.array(diff)
        return out

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return 1 / (1 + np.exp(-(self._log_odds(df) + self.logit_shift)))

    def after_register(self, run_id: int) -> None:
        """Keep the best adapter as models/<name>-run<id>/ (the base model stays in the HF cache)."""
        final = self.out_dir / f"{self.name}-run{run_id}"
        if final.exists():
            shutil.rmtree(final)
        shutil.copytree(self.best_dir, final)
        (final / "edgewatch.json").write_text(json.dumps({**self.params, "train_log": self.train_log}, indent=2, default=str))
        shutil.rmtree(self.work_dir / "data", ignore_errors=True)   # training files are large and reproducible
        log.info("saved adapter to %s (work files in %s)", final, self.work_dir)
