"""Track A: a pretrained encoder (ModernBERT) with a classification head.

The encoder reads the day-one text (modeling/text.py) and a single-output
linear head turns its [CLS] representation into a logit: "exploited within
the label window?". All weights are fine-tuned (full fine-tune, ~150M
parameters for ModernBERT-base), which fits easily in 24 GB.

Training choices, all fixed before looking at validation:
* Class balance: exploited CVEs are ~0.3% of the weighted data. Batches are
  drawn with a weighted sampler so about `pos_share` of each batch is positive,
  and negatives are drawn in proportion to their sample weights.
* Model selection: the best epoch is chosen on a DEV slice, the last
  `dev_months` of the training period, never on validation.
* Probabilities: oversampling inflates them, so logits are shifted back to the
  real (weighted) base rate. Ranking is unaffected; calibration becomes honest.

torch and transformers are imported lazily: `pip install -e ".[encoder]"`.
"""
from __future__ import annotations

import json
import logging
import math
import time
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import ROOT
from .data import fit_dev_split, prior_shift, sampling_probs
from .metrics import average_precision
from .text import build_text

log = logging.getLogger(__name__)
DEFAULT_BASE = "answerdotai/ModernBERT-base"


def pick_device(requested: str | None = None):
    import torch
    if requested:
        return torch.device(requested)
    if torch.backends.mps.is_available():
        return torch.device("mps")
    if torch.cuda.is_available():
        return torch.device("cuda")
    return torch.device("cpu")


class EncoderModel:
    family, probabilistic = "encoder", True

    def __init__(self, name: str = "encoder", base: str = DEFAULT_BASE, epochs: int = 3,
                 lr: float = 3e-5, batch_size: int = 16, max_len: int = 256, pos_share: float = 0.2,
                 dev_months: int = 3, train_from: str | None = None, weight_decay: float = 0.01,
                 warmup: float = 0.1, seed: int = 0, device: str | None = None,
                 limit: int | None = None, loader=None, out_dir: Path | None = None):
        self.name = name
        self.params = {"base": base, "epochs": epochs, "lr": lr, "batch_size": batch_size,
                       "max_len": max_len, "pos_share": pos_share, "dev_months": dev_months,
                       "train_from": train_from, "weight_decay": weight_decay, "warmup": warmup,
                       "seed": seed, "limit": limit}
        self.base, self.epochs, self.lr, self.batch_size = base, epochs, lr, batch_size
        self.max_len, self.pos_share, self.dev_months = max_len, pos_share, dev_months
        self.train_from, self.weight_decay, self.warmup, self.seed = train_from, weight_decay, warmup, seed
        self.limit, self.requested_device = limit, device
        self.loader = loader or self._load_pretrained   # tests inject a tiny model here
        self.out_dir = out_dir or ROOT / "models"
        self.train_log: list[dict] = []
        self.logit_shift = 0.0

    # ------------------------------------------------------------------ loading

    def _load_pretrained(self):
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        extra = {"reference_compile": False} if "modernbert" in self.base.lower() else {}
        tok = AutoTokenizer.from_pretrained(self.base)
        try:
            model = AutoModelForSequenceClassification.from_pretrained(self.base, num_labels=1, **extra)
        except TypeError:   # newer transformers no longer take reference_compile here
            model = AutoModelForSequenceClassification.from_pretrained(self.base, num_labels=1)
        return model, tok

    # ------------------------------------------------------------------ helpers

    def _encode(self, texts: list[str]) -> list[dict]:
        enc = self.tokenizer(texts, truncation=True, max_length=self.max_len)
        return [{k: enc[k][i] for k in ("input_ids", "attention_mask")} for i in range(len(texts))]

    def _batches(self, encoded: list[dict], order, batch_size: int):
        for i in range(0, len(order), batch_size):
            items = [encoded[j] for j in order[i:i + batch_size]]
            batch = self.tokenizer.pad(items, return_tensors="pt")
            yield {k: v.to(self.device) for k, v in batch.items() if k in ("input_ids", "attention_mask")}, \
                order[i:i + batch_size]

    def _logits(self, encoded: list[dict], batch_size: int = 64) -> np.ndarray:
        import torch
        self.model.train(False)   # inference mode; identical to torch's .eval()
        out = np.empty(len(encoded), dtype=np.float64)
        order = np.arange(len(encoded))
        # sort by length so batches pad less (faster inference)
        order = order[np.argsort([len(e["input_ids"]) for e in encoded], kind="stable")]
        with torch.no_grad():
            for batch, idx in self._batches(encoded, order, batch_size):
                out[idx] = self.model(**batch).logits[:, 0].float().cpu().numpy()
        return out

    # ------------------------------------------------------------------ fit / score

    def _schedule(self, total: int):
        """AdamW with linear warm-up then linear decay over `total` steps."""
        import torch
        opt = torch.optim.AdamW(self.model.parameters(), lr=self.lr, weight_decay=self.weight_decay)
        warm = max(1, int(self.warmup * total))
        sched = torch.optim.lr_scheduler.LambdaLR(
            opt, lambda s: min((s + 1) / warm, max(0.0, (total - s) / max(1, total - warm))))
        return opt, sched

    def _train_epoch(self, epoch: int, fit_enc, order, y_t, opt, sched, progress: dict) -> list[float]:
        """One pass over the class-balanced draw `order`; returns the batch losses."""
        import torch
        loss_fn = torch.nn.BCEWithLogitsLoss()
        self.model.train()
        running = []
        for batch, idx in self._batches(fit_enc, order, self.batch_size):
            loss = loss_fn(self.model(**batch).logits[:, 0], y_t[idx].to(self.device))
            opt.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
            opt.step()
            sched.step()
            running.append(float(loss))
            self._log_step(epoch, running, progress)
        return running

    @staticmethod
    def _log_step(epoch: int, running: list[float], progress: dict) -> None:
        progress["step"] += 1
        step, total = progress["step"], progress["total"]
        if step % 50 == 0 or step == total:
            rate = step / (time.time() - progress["t0"])
            log.info("epoch %d  step %d/%d  loss %.4f  (%.1f steps/s, ~%d min left)",
                     epoch, step, total, np.mean(running[-50:]), rate, (total - step) / rate / 60)

    def _prepare(self, train: pd.DataFrame):
        """Load the model, split fit/dev, tokenize; returns (fit_df, dev_df, fit_enc, dev_enc)."""
        self.device = pick_device(self.requested_device)
        fit_df, dev_df = fit_dev_split(train, self.dev_months, self.train_from, self.limit, self.seed)
        log.info("encoder: %s on %s | fit %d rows (%d exploited), dev %d rows (%d exploited)",
                 self.base, self.device, len(fit_df), int(fit_df.label.sum()), len(dev_df), int(dev_df.label.sum()))
        self.model, self.tokenizer = self.loader()
        self.model.to(self.device)
        fit_enc = self._encode([build_text(r) for r in fit_df.to_dict("records")])
        dev_enc = self._encode([build_text(r) for r in dev_df.to_dict("records")])
        return fit_df, dev_df, fit_enc, dev_enc

    def fit(self, train: pd.DataFrame) -> "EncoderModel":
        import torch

        torch.manual_seed(self.seed)
        rng = np.random.default_rng(self.seed)
        fit_df, dev_df, fit_enc, dev_enc = self._prepare(train)
        y = fit_df["label"].to_numpy(np.float32)
        w = fit_df["sample_weight"].to_numpy(np.float64)
        # Class-balanced draws, then undo the oversampling in the output probabilities.
        probs = sampling_probs(y, w, self.pos_share)
        self.logit_shift = prior_shift(y, w, self.pos_share)
        total = math.ceil(len(fit_df) / self.batch_size) * self.epochs
        opt, sched = self._schedule(total)
        y_t = torch.tensor(y)

        best_ap, best_state = -1.0, None
        progress = {"step": 0, "total": total, "t0": time.time()}
        for epoch in range(1, self.epochs + 1):
            order = rng.choice(len(fit_df), size=len(fit_df), replace=True, p=probs)
            running = self._train_epoch(epoch, fit_enc, order, y_t, opt, sched, progress)
            ap = average_precision(self._logits(dev_enc), dev_df["label"].to_numpy(float)) or 0.0
            self.train_log.append({"epoch": epoch, "train_loss": float(np.mean(running)), "dev_avg_precision": ap})
            log.info("epoch %d done: train loss %.4f, dev average precision %.3f", epoch, np.mean(running), ap)
            if ap > best_ap:
                best_ap = ap
                best_state = {k: v.detach().to("cpu").clone() for k, v in self.model.state_dict().items()}
        self.model.load_state_dict(best_state)
        self.params["best_epoch"] = int(np.argmax([e["dev_avg_precision"] for e in self.train_log]) + 1)
        self.params["logit_shift"] = self.logit_shift
        self.params["minutes"] = round((time.time() - progress["t0"]) / 60, 1)
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        enc = self._encode([build_text(r) for r in df.to_dict("records")])
        logits = self._logits(enc) + self.logit_shift
        return 1 / (1 + np.exp(-logits))

    @classmethod
    def load(cls, path: Path, device: str | None = None) -> "EncoderModel":
        """A trained run saved by after_register (models/<name>-run<id>/), ready to score."""
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        path = Path(path)
        params = json.loads((path / "edgewatch.json").read_text())
        keep = {k: params[k] for k in ("max_len", "seed") if k in params}
        m = cls(name=path.name.rsplit("-run", 1)[0], base=str(path), device=device, **keep)
        m.params = params
        m.logit_shift = float(params.get("logit_shift", 0.0))
        m.device = pick_device(device)
        m.tokenizer = AutoTokenizer.from_pretrained(path)
        # the saved config already carries the training-time settings (e.g. reference_compile)
        m.model = AutoModelForSequenceClassification.from_pretrained(path).to(m.device)
        return m

    def after_register(self, run_id: int) -> None:
        """Save the weights next to the registry entry: models/<name>-run<id>/."""
        path = Path(self.out_dir) / f"{self.name}-run{run_id}"
        path.mkdir(parents=True, exist_ok=True)
        self.model.save_pretrained(path)
        self.tokenizer.save_pretrained(path)
        (path / "edgewatch.json").write_text(json.dumps(self.params, indent=2, default=str))
        log.info("saved model to %s", path)
