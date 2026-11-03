"""Paired comparison, ensembles, and an end-to-end LoRA run with a tiny Llama
(the LoRA test runs only where mlx + mlx-lm are installed)."""
import importlib.util
import json
from datetime import date, timedelta

import numpy as np
import pandas as pd
import pytest

from edgewatch.db import connect, init_db
from edgewatch.modeling.metrics import paired_bootstrap

from test_encoder import _frame


# ------------------------------------------------------------------ paired comparison

def _graded(n_weeks=20, per_week=10, seed=0):
    rng = np.random.default_rng(seed)
    weeks = [date(2025, 1, 6) + timedelta(weeks=i) for i in range(n_weeks)]
    g = pd.DataFrame({"week": np.repeat(weeks, per_week)})
    g["label"] = (rng.random(len(g)) < 0.1).astype(float)
    return g


def test_paired_bootstrap_detects_a_clearly_better_model():
    g = _graded()
    y = g["label"].to_numpy()
    good = y + np.random.default_rng(1).random(len(y)) * 0.1     # ranks every positive first
    bad = np.random.default_rng(2).random(len(y))                # random ranking
    r = paired_bootstrap(g, good, bad, reps=300)
    assert r["diff"] > 0.5 and r["range"][0] > 0 and r["p_better"] > 0.95


def test_paired_bootstrap_identical_models_is_zero():
    g = _graded()
    s = np.random.default_rng(3).random(len(g))
    r = paired_bootstrap(g, s, s.copy(), reps=200)
    assert r["diff"] == 0 and r["range"] == [0.0, 0.0] and r["p_better"] == 0


# ------------------------------------------------------------------ ensembles

@pytest.fixture()
def registry(tmp_path, monkeypatch):
    """A database with two 'trained' models' validation scores on six core CVEs."""
    import importlib
    monkeypatch.setenv("EDGEWATCH_DB", str(tmp_path / "ens.db"))
    import edgewatch.config, edgewatch.db, edgewatch.modeling.ensemble as ens  # noqa: E401
    for m in (edgewatch.config, edgewatch.db, ens):
        importlib.reload(m)
    edgewatch.db.init_db()
    with edgewatch.db.connect() as conn:
        for rid, name in ((1, "a"), (2, "b")):
            conn.execute("INSERT INTO model_runs (run_id, model, family, label_days, created_at) "
                         "VALUES (?, ?, 'encoder', 30, 'x')", (rid, name))
        a = [0.9, 0.8, 0.1, 0.2, 0.3, None]       # None: member didn't score this CVE
        b = [9.8, 5.0, 9.0, 1.0, 2.0, 3.0]        # a different scale entirely
        for i in range(6):
            conn.execute("INSERT INTO predictions VALUES (1, ?, 'val', ?, 'x')", (f"CVE-{i}", a[i]))
            conn.execute("INSERT INTO predictions VALUES (2, ?, 'val', ?, 'x')", (f"CVE-{i}", b[i]))
    return ens


def test_ensemble_averages_ranks(registry):
    m = registry.EnsembleModel("ens", ["a", "b"])
    assert m.members == {"a#1": 1, "b#2": 2}
    df = pd.DataFrame({"cve_id": [f"CVE-{i}" for i in range(6)], "split": "val"})
    s = m.score(df)
    assert s.argmax() == 0                         # top for a, top for b
    assert s[5] == pytest.approx((0 + 3 / 6) / 2)  # unscored by a -> lowest rank there
    w = registry.EnsembleModel("ens-b", ["a", "b"], weights=[0, 1]).score(df)
    assert list(np.argsort(-w)) == list(np.argsort(-np.array([9.8, 5.0, 9.0, 1.0, 2.0, 3.0])))


def test_ensemble_errors_clearly(registry):
    with pytest.raises(RuntimeError, match="no model run"):
        registry.EnsembleModel("x", ["missing"])
    m = registry.EnsembleModel("x", ["a", "b"])
    with pytest.raises(RuntimeError, match="no test predictions"):
        m.score(pd.DataFrame({"cve_id": ["CVE-0"], "split": "test"}))


# ------------------------------------------------------------------ LLM prompt + LoRA end to end

def test_prompt_has_question_and_no_answer():
    from edgewatch.modeling.llm import messages
    row = _frame(10).iloc[0].to_dict()
    msgs = messages(row, 30)
    assert [m["role"] for m in msgs] == ["system", "user"]
    assert "within 30 days" in msgs[1]["content"] and "Vendor: Fortinet" in msgs[1]["content"]
    assert messages(row, 30, answer="Yes")[-1] == {"role": "assistant", "content": "Yes"}


needs_mlx = pytest.mark.skipif(importlib.util.find_spec("mlx") is None or importlib.util.find_spec("mlx_lm") is None,
                               reason="mlx / mlx-lm not installed")


def _tiny_llama(path, texts):
    """A 2-layer random Llama + word-level tokenizer with a chat template, in MLX format."""
    import mlx.core as mx
    from mlx.utils import tree_flatten
    from mlx_lm.models import llama
    from tokenizers import Tokenizer, models, pre_tokenizers, trainers
    from transformers import PreTrainedTokenizerFast

    tk = Tokenizer(models.WordLevel(unk_token="[UNK]"))
    tk.pre_tokenizer = pre_tokenizers.Whitespace()
    tk.train_from_iterator(texts + ["Yes No"], trainers.WordLevelTrainer(special_tokens=["[PAD]", "[UNK]", "[EOS]"]))
    tok = PreTrainedTokenizerFast(tokenizer_object=tk, pad_token="[PAD]", unk_token="[UNK]", eos_token="[EOS]")
    tok.chat_template = ("{% for m in messages %}{{ m['role'] }} : {{ m['content'] }} [EOS] {% endfor %}"
                         "{% if add_generation_prompt %}assistant : {% endif %}")
    tok.save_pretrained(path)
    cfg = dict(model_type="llama", hidden_size=32, num_hidden_layers=2, intermediate_size=64,
               num_attention_heads=2, num_key_value_heads=2, rms_norm_eps=1e-5, vocab_size=tok.vocab_size,
               rope_theta=10000.0, tie_word_embeddings=True)
    (path / "config.json").write_text(json.dumps(cfg))
    model = llama.Model(llama.ModelArgs(**cfg))
    mx.save_safetensors(str(path / "model.safetensors"), dict(tree_flatten(model.parameters())))


@needs_mlx
def test_llm_lora_trains_scores_and_saves(tmp_path):
    from edgewatch.modeling.llm import LLMModel, messages
    from edgewatch.modeling.text import build_text
    df = _frame(200)
    base = tmp_path / "tiny-llama"
    base.mkdir()
    _tiny_llama(base, [m["content"] for r in df.to_dict("records") for m in messages(r, 30)])
    m = LLMModel(base=str(base), iters=8, batch_size=2, lr=5e-3, num_layers=-1, max_seq_len=256,
                 checkpoints=2, dev_negatives=20, out_dir=tmp_path / "models")
    m.fit(df)
    assert [e["iter"] for e in m.train_log] == [4, 8]           # both checkpoints compared on dev
    s = m.score(df.head(12))
    assert s.shape == (12,) and np.all((s > 0) & (s < 1))
    m.after_register(5)
    saved = tmp_path / "models" / "llm-run5"
    assert (saved / "adapters.safetensors").exists() and (saved / "edgewatch.json").exists()
    assert not (m.work_dir / "data").exists()                   # training files cleaned up


def test_mlx_mpi_is_disabled_for_training(tmp_path, monkeypatch):
    """Anaconda's MPICH makes MLX abort; training must run with MPI loading disabled."""
    import subprocess as sp
    from edgewatch.modeling import llm
    seen = {}

    class FakeProc:
        stdout = iter(["Iter 10: Train loss 0.5\n"])
        returncode = 0
        def wait(self):
            return 0

    def fake_popen(cmd, env=None, **kw):
        seen["env"] = env
        return FakeProc()

    monkeypatch.delenv("MLX_MPI_LIBNAME", raising=False)
    monkeypatch.setattr(sp, "Popen", fake_popen)
    llm.LLMModel(out_dir=tmp_path)._train_subprocess(tmp_path / "cfg.json")
    assert seen["env"]["MLX_MPI_LIBNAME"] == llm.NO_MPI
    assert (tmp_path / "training.log").read_text().startswith("Iter 10")
