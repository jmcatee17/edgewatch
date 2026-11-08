"""Text rendering (always) and an end-to-end encoder run with a tiny, randomly
initialized ModernBERT (only when torch + transformers are installed)."""
from datetime import date, timedelta

import numpy as np
import pandas as pd
import pytest

from edgewatch.modeling.text import build_text, cvss_text


def _row(**kw):
    base = dict(cve_id="CVE-2024-1", edge_vendor="Fortinet", vendor="fortinet", product="fortios",
                segment="core", edge_category="firewall_vpn",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_version="3.1", cvss_day1=9.8,
                cwe_ids=["CWE-787"], vendor_prior_kev=27, vendor_prior_kev_365d=6,
                reference_urls=["https://www.fortiguard.com/psirt/FG-IR-24-1", "https://fortiguard.com/x"],
                description="A heap-based buffer overflow in FortiOS SSL-VPN may allow a remote attacker...",
                epss=0.9, label=1)
    base.update(kw)
    return base


def test_text_has_day_one_facts_only():
    t = build_text(_row())
    assert "Vendor: Fortinet | Product: fortios | Device: firewall / VPN (enterprise edge)" in t
    assert "CVSS 3.1 9.8 critical: network attack, low complexity, no privileges" in t
    assert "CWE-787 out-of-bounds write" in t
    assert "27 earlier KEV entries, 6 in the past year" in t
    assert "References: fortiguard.com" in t and t.count("fortiguard.com") == 1
    assert "0.9" not in t                      # EPSS never enters the text
    assert "label" not in t.lower()


def test_text_handles_missing_values():
    t = build_text(_row(edge_vendor=None, vendor=None, product=None, segment="non_edge", edge_category=None,
                        cvss_vector=None, cvss_version=None, cvss_day1=float("nan"), cwe_ids=[],
                        vendor_prior_kev=0, vendor_prior_kev_365d=0, reference_urls=[], description=None))
    assert "Vendor: unknown" in t and "not an edge device" in t
    assert "CVSS: not provided" in t and "no earlier KEV entries" in t
    assert cvss_text("AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0", 7.5).startswith("CVSS 2.0 7.5 high: network attack")


# ------------------------------------------------------------------ end to end with a tiny model

needs_torch = pytest.mark.skipif(
    __import__("importlib.util").util.find_spec("torch") is None
    or __import__("importlib.util").util.find_spec("transformers") is None,
    reason="torch/transformers not installed")


def _tiny_loader(texts):
    from tokenizers import Tokenizer, models, pre_tokenizers, trainers
    from transformers import ModernBertConfig, ModernBertForSequenceClassification, PreTrainedTokenizerFast

    tk = Tokenizer(models.WordLevel(unk_token="[UNK]"))
    tk.pre_tokenizer = pre_tokenizers.Whitespace()
    tk.train_from_iterator(texts, trainers.WordLevelTrainer(special_tokens=["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]"]))
    tok = PreTrainedTokenizerFast(tokenizer_object=tk, pad_token="[PAD]", unk_token="[UNK]",
                                  cls_token="[CLS]", sep_token="[SEP]", mask_token="[MASK]")
    cfg = ModernBertConfig(vocab_size=tok.vocab_size, hidden_size=32, intermediate_size=64,
                           num_hidden_layers=2, num_attention_heads=2, max_position_embeddings=512,
                           pad_token_id=0, cls_token_id=2, sep_token_id=3, num_labels=1,
                           reference_compile=False)
    return lambda: (ModernBertForSequenceClassification(cfg), tok)


def _frame(n=240):
    rng = np.random.default_rng(1)
    start = date(2024, 1, 1)
    rows = []
    for i in range(n):
        rce = rng.random() < 0.3
        lab = float(rce and rng.random() < 0.6)
        rows.append(_row(cve_id=f"CVE-2024-{i}", label=lab, sample_weight=1.0 if lab else 2.0,
                         published=start + timedelta(days=int(i * 365 / n)),
                         description="unauthenticated remote code execution in the VPN" if rce else "stored XSS in a settings page"))
    return pd.DataFrame(rows)


@needs_torch
def test_encoder_trains_scores_and_saves(tmp_path):
    from edgewatch.modeling.encoder import EncoderModel
    df = _frame()
    loader = _tiny_loader([build_text(r) for r in df.to_dict("records")])
    m = EncoderModel(epochs=3, lr=1e-3, batch_size=16, max_len=96, dev_months=3, device="cpu",
                     loader=loader, out_dir=tmp_path)
    m.fit(df)
    s = m.score(df)
    assert s.shape == (len(df),) and np.all((s > 0) & (s < 1))
    assert len(m.train_log) == 3 and 1 <= m.params["best_epoch"] <= 3
    # the toy signal (RCE text) should be learned
    assert s[df.label.to_numpy() == 1].mean() > s[df.label.to_numpy() == 0].mean()
    m.after_register(99)
    assert (tmp_path / "encoder-run99" / "edgewatch.json").exists()
    # a saved run loads back and scores the same (used by `edgewatch final`)
    again = EncoderModel.load(tmp_path / "encoder-run99", device="cpu")
    assert again.name == "encoder" and again.logit_shift == m.logit_shift
    np.testing.assert_allclose(again.score(df), s, rtol=1e-4, atol=1e-6)


@needs_torch
def test_encoder_requires_positives_in_dev():
    from edgewatch.modeling.encoder import EncoderModel
    df = _frame()
    df.loc[df.published > date(2024, 10, 1), "label"] = 0.0
    m = EncoderModel(epochs=1, device="cpu", loader=_tiny_loader(["x"]))
    with pytest.raises(RuntimeError, match="positives in both"):
        m.fit(df)
