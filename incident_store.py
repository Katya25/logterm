import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import faiss

INC_DIR = Path("incident_store")
INC_JSONL = INC_DIR / "incidents.jsonl"
INC_INDEX = INC_DIR / "incidents.faiss"

def _ensure_dir():
    INC_DIR.mkdir(parents=True, exist_ok=True)

def _load_all_incidents() -> List[Dict[str, Any]]:
    if not INC_JSONL.exists():
        return []
    out = []
    with INC_JSONL.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out

def _write_incident(obj: Dict[str, Any]) -> None:
    _ensure_dir()
    with INC_JSONL.open("a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def _create_or_load_index(dim: int) -> faiss.Index:
    _ensure_dir()
    if INC_INDEX.exists():
        return faiss.read_index(str(INC_INDEX))
    # cosine search -> use inner product on normalized vectors
    idx = faiss.IndexFlatIP(dim)
    faiss.write_index(idx, str(INC_INDEX))
    return idx

def _save_index(index: faiss.Index) -> None:
    _ensure_dir()
    faiss.write_index(index, str(INC_INDEX))

def add_incident(
    embedder,
    summary_text: str,
    label: str,
    prob_danger: float,
    threshold: float,
    events: List[Dict[str, Any]],
    raw_tail: Optional[str] = None,
    source: str = "stream",
) -> Dict[str, Any]:
    """
    Saves incident to JSONL and adds embedding to FAISS.
    """
    _ensure_dir()

    vec = embedder.encode([summary_text], normalize_embeddings=True)
    vec = np.asarray(vec, dtype="float32")
    dim = vec.shape[1]

    index = _create_or_load_index(dim)

    # id = next integer
    incidents = _load_all_incidents()
    next_id = len(incidents)

    obj = {
        "id": next_id,
        "ts": int(time.time()),
        "source": source,
        "label": label,
        "prob_danger": float(prob_danger),
        "threshold": float(threshold),
        "events": events[:10],
        "summary": summary_text,
        "raw_tail": raw_tail or "",
    }

    _write_incident(obj)

    index.add(vec)
    _save_index(index)

    return obj

def search_similar_incidents(
    embedder,
    query_summary: str,
    top_k: int = 3,
) -> List[Dict[str, Any]]:
    """
    Returns top_k most similar saved incidents by cosine similarity.
    """
    incidents = _load_all_incidents()
    if not incidents or not INC_INDEX.exists():
        return []

    vec = embedder.encode([query_summary], normalize_embeddings=True)
    vec = np.asarray(vec, dtype="float32")

    index = faiss.read_index(str(INC_INDEX))
    scores, idxs = index.search(vec, top_k)

    results = []
    for score, idx in zip(scores[0], idxs[0]):
        if idx < 0:
            continue
        try:
            inc = incidents[int(idx)]
        except Exception:
            continue
        results.append({
            "id": inc["id"],
            "score": float(score),
            "label": inc.get("label"),
            "prob_danger": inc.get("prob_danger"),
            "events": inc.get("events", [])[:5],
            "summary": inc.get("summary", "")[:2000],
        })
    return results