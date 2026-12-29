"""ONNX INT8 multilingual BIO-NER analyzer (RU + EN + mixed JSON) + deterministic recognizers.

Replaces spaCy ru_core_news_lg + en_core_web_lg (~1.7 GiB RSS, 24-29s tail timeouts) with a
single pruned INT8 ONNX token-classification model (~240 MiB RSS, ~5ms p50 on 500B) paired with
pure-Python structured recognizers. Language-agnostic: detects Cyrillic and Latin PII equally
well inside mixed RU+EN JSON payloads regardless of the caller's ``lang`` hint.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import numpy as np
import onnxruntime as ort
from services.pii.recognizers import EntitySpan, recognize_structured
from tokenizers import Tokenizer

MODEL_DIR = Path(os.environ.get("PII_MODEL_DIR", "/app/models/guard_pii_ner"))
MODEL_FILE = os.environ.get("PII_MODEL_FILE", "guard_pii_ner.int8.onnx")
MODEL_NAME = os.environ.get("PII_MODEL_NAME", "guard-pii-ner-e5-small-int8-v2")
ONNX_INTRA_THREADS = int(os.environ.get("PII_ONNX_INTRA_THREADS", "2"))

_CHUNK_CHARS = 1100
_STRIDE_CHARS = 900
_DEFAULT_MAX_LENGTH = 384
_MIN_NER_SCORE = 0.5


def _softmax_last(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=-1, keepdims=True)


def _decode_bio_spans(
    probs: np.ndarray,
    offsets: list[tuple[int, int]],
    id2label: dict[int, str],
    *,
    min_score: float,
) -> list[EntitySpan]:
    pred_ids = np.argmax(probs, axis=-1)
    pred_scores = np.max(probs, axis=-1)
    spans: list[EntitySpan] = []
    cur_ent: str | None = None
    cur_start = 0
    cur_end = 0
    cur_scores: list[float] = []

    def flush() -> None:
        nonlocal cur_ent
        if cur_ent is not None and cur_scores:
            score = float(np.mean(cur_scores))
            if score >= min_score and cur_end > cur_start:
                spans.append(EntitySpan(cur_start, cur_end, cur_ent, round(score, 4)))
        cur_ent = None

    for idx, (ts, te) in enumerate(offsets):
        if te <= ts:
            flush()
            continue
        tag = id2label.get(int(pred_ids[idx]), "O")
        sc = float(pred_scores[idx])
        if tag == "O":
            flush()
        elif tag.startswith("B-"):
            flush()
            cur_ent = tag[2:]
            cur_start, cur_end = ts, te
            cur_scores = [sc]
        elif tag.startswith("I-"):
            ent = tag[2:]
            if cur_ent == ent:
                cur_end = te
                cur_scores.append(sc)
            else:
                flush()
                cur_ent = ent
                cur_start, cur_end = ts, te
                cur_scores = [sc]
    flush()
    return spans


def _merge_spans(structured: list[EntitySpan], ner: list[EntitySpan]) -> list[EntitySpan]:
    """Combine structured and NER spans, deduplicating overlaps while preferring exact matches."""
    kept: list[EntitySpan] = list(structured)
    for cand in sorted(ner, key=lambda sp: (-sp.score, sp.start)):
        if any(k.start < cand.end and cand.start < k.end for k in kept):
            continue
        kept.append(cand)
    kept.sort(key=lambda sp: sp.start)
    return kept


class OnnxPiiAnalyzer:
    """Thread-safe INT8 ONNX BIO-NER + deterministic structured PII analyzer."""

    def __init__(
        self,
        model_dir: Path = MODEL_DIR,
        *,
        model_file: str = MODEL_FILE,
        intra_threads: int = ONNX_INTRA_THREADS,
    ) -> None:
        onnx_path = model_dir / model_file
        tok_path = model_dir / "tokenizer.json"
        meta_path = model_dir / "metadata.json"
        if not onnx_path.is_file() or not tok_path.is_file():
            raise FileNotFoundError(f"ONNX PII bundle not found in {model_dir}")

        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        raw_id2label = meta.get(
            "id2label",
            {"0": "O", "1": "B-PERSON", "2": "I-PERSON", "3": "B-LOCATION", "4": "I-LOCATION"},
        )
        self._id2label: dict[int, str] = {int(k): str(v) for k, v in raw_id2label.items()}
        self._max_length: int = int(meta.get("max_length", _DEFAULT_MAX_LENGTH))
        self.model_name: str = str(meta.get("tag") or MODEL_NAME)

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, intra_threads)
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        # Disable ORT's high-water-mark CPU arena so occasional 32 KB payloads do not
        # permanently pin peak scratch buffers in RSS.
        opts.enable_cpu_mem_arena = False
        opts.enable_mem_pattern = False
        self._session = ort.InferenceSession(
            str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"]
        )
        self._tokenizer = Tokenizer.from_file(str(tok_path))

    def _predict_ner(self, text: str, *, min_score: float) -> list[EntitySpan]:
        if not text:
            return []
        windows: list[tuple[int, str]] = []
        if len(text) <= _CHUNK_CHARS:
            windows.append((0, text))
        else:
            pos = 0
            while pos < len(text):
                windows.append((pos, text[pos : pos + _CHUNK_CHARS]))
                if pos + _CHUNK_CHARS >= len(text):
                    break
                pos += _STRIDE_CHARS

        raw_spans: list[EntitySpan] = []
        for base_off, chunk in windows:
            enc = self._tokenizer.encode(chunk)
            ids_seq = enc.ids[: self._max_length]
            offsets = enc.offsets[: self._max_length]
            if not ids_seq:
                continue
            ids = np.array([ids_seq], dtype=np.int64)
            mask = np.ones_like(ids, dtype=np.int64)
            logits = self._session.run(None, {"input_ids": ids, "attention_mask": mask})[0][0]
            probs = _softmax_last(np.asarray(logits, dtype=np.float64))
            for sp in _decode_bio_spans(probs, offsets, self._id2label, min_score=min_score):
                raw_spans.append(
                    EntitySpan(base_off + sp.start, base_off + sp.end, sp.entity_type, sp.score)
                )

        raw_spans.sort(key=lambda sp: (-sp.score, sp.start))
        deduped: list[EntitySpan] = []
        for cand in raw_spans:
            if any(
                k.entity_type == cand.entity_type and k.start < cand.end and cand.start < k.end
                for k in deduped
            ):
                continue
            deduped.append(cand)
        deduped.sort(key=lambda sp: sp.start)
        return deduped

    def analyze(
        self,
        *,
        text: str,
        language: str = "en",
        score_threshold: float = 0.0,
    ) -> list[EntitySpan]:
        """Analyze ``text`` for RU+EN PII regardless of ``language``."""
        _ = language
        structured = recognize_structured(text)
        ner = self._predict_ner(text, min_score=max(score_threshold, _MIN_NER_SCORE))
        merged = _merge_spans(structured, ner)
        if score_threshold <= 0.0:
            return merged
        return [sp for sp in merged if sp.score >= score_threshold]


def build_analyzer(languages: tuple[str, ...] = ("ru", "en")) -> OnnxPiiAnalyzer:
    _ = languages
    return OnnxPiiAnalyzer()
