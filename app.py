import os
import json
import re
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from collections import defaultdict, Counter

import numpy as np
import pandas as pd
from dotenv import load_dotenv
from flask import Flask, request, jsonify, send_from_directory

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

import faiss
from sentence_transformers import SentenceTransformer
from openai import OpenAI

from incident_store import add_incident, search_similar_incidents
from alert_store import add_alert, get_recent_alerts, clear_alerts


# Setup
load_dotenv()

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
client = OpenAI(api_key=OPENAI_API_KEY) if OPENAI_API_KEY else None

TRAIN_PATH = Path("data/request_logs_dataset.jsonl")
DEFAULT_THRESHOLD = 0.55

RAG_DIR = Path("rag_store")
RAG_INDEX_PATH = RAG_DIR / "index.faiss"
RAG_DOCS_PATH = RAG_DIR / "docs.json"
EMBED_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
TOP_K = 3

WINDOW_MAX_LINES = 20
STREAM_MAX_LINES = 1000

app = Flask(__name__, static_folder="static", static_url_path="/static")


# Helpers
def clamp_threshold(x: float) -> float:
    try:
        x = float(x)
    except Exception:
        return DEFAULT_THRESHOLD
    if x != x:  # NaN
        return DEFAULT_THRESHOLD
    return max(0.0, min(1.0, x))


def clamp01(x: float) -> float:
    try:
        x = float(x)
    except Exception:
        return 0.0
    return max(0.0, min(1.0, x))


def normalize_lines(text: str) -> List[str]:
    return [ln.strip() for ln in (text or "").splitlines() if ln and ln.strip()]


def build_window_text(lines: List[str], max_lines: int = WINDOW_MAX_LINES) -> str:
    cleaned = [ln.strip() for ln in lines if ln and ln.strip()]
    cleaned = cleaned[-max_lines:]
    return "\n".join(cleaned)


def safe_top_event(events: List[Dict[str, Any]]) -> str:
    if not events:
        return ""
    try:
        return str(events[0].get("type") or "")
    except Exception:
        return ""


# Dataset / ML model
def load_jsonl(path: Path) -> pd.DataFrame:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return pd.DataFrame(rows)


def to_binary_label(df: pd.DataFrame) -> pd.Series:
    it = df.get("incident_type", pd.Series([None] * len(df))).fillna("").astype(str).str.lower().str.strip()
    rl = df.get("risk_level", pd.Series([None] * len(df))).fillna("").astype(str).str.lower().str.strip()

    labels = []
    for incident, risk in zip(it.tolist(), rl.tolist()):
        if incident:
            labels.append(0 if incident in {"normal", "normal_404"} else 1)
        else:
            if risk == "low":
                labels.append(0)
            elif risk in {"medium", "high"}:
                labels.append(1)
            else:
                labels.append(None)

    return pd.Series(labels, index=df.index, name="label")


def train_model():
    if not TRAIN_PATH.exists():
        raise FileNotFoundError(f"Train file not found: {TRAIN_PATH}")

    df = load_jsonl(TRAIN_PATH)
    df["label"] = to_binary_label(df)
    df = df[df["log"].notnull() & df["label"].notnull()].copy()

    X = df["log"].astype(str)
    y = df["label"].astype(int)

    vec = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2),
        max_features=5000,
    )
    X_vec = vec.fit_transform(X)

    clf = LogisticRegression(
        max_iter=4000,
        class_weight="balanced",
        solver="liblinear",
    )
    clf.fit(X_vec, y)
    return vec, clf


print("Training ML triage model...")
VECTORIZER, CLF = train_model()
print("ML model ready.")


# RAG store (knowledge)
def load_rag_store():
    if not RAG_INDEX_PATH.exists() or not RAG_DOCS_PATH.exists():
        raise FileNotFoundError(
            "RAG store missing. Run: python3 build_rag_index.py\n"
            f"Expected: {RAG_INDEX_PATH} and {RAG_DOCS_PATH}"
        )

    docs = json.loads(RAG_DOCS_PATH.read_text(encoding="utf-8"))
    index = faiss.read_index(str(RAG_INDEX_PATH))
    embedder = SentenceTransformer(EMBED_MODEL_NAME)
    return docs, index, embedder


print("Loading RAG store...")
RAG_DOCS, RAG_INDEX, EMBEDDER = load_rag_store()
print("RAG ready. docs:", len(RAG_DOCS))


def rag_retrieve(query: str, top_k: int = TOP_K) -> List[Dict[str, Any]]:
    q = EMBEDDER.encode([query], normalize_embeddings=True)
    q = np.asarray(q, dtype="float32")

    scores, idxs = RAG_INDEX.search(q, top_k)
    results = []
    for score, idx in zip(scores[0], idxs[0]):
        if idx < 0:
            continue
        doc = RAG_DOCS[int(idx)]
        results.append({"id": doc["id"], "text": doc["text"], "score": float(score)})
    return results


# IOC / Rule-based detection (hard signals)
def ioc_force_danger(log_line: str) -> Optional[str]:
    s = (log_line or "").lower()

    if "169.254.169.254" in s or "latest/meta-data" in s:
        return "Possible SSRF to cloud metadata service"
    if "http://127.0.0.1" in s or "http://localhost" in s:
        return "Possible SSRF to localhost"
    if "../" in s or "..%2f" in s or "%2e%2e%2f" in s or "/etc/passwd" in s:
        return "Possible directory traversal attempt"
    if "<script" in s or "onerror=" in s or "javascript:" in s:
        return "Possible XSS payload"
    if " or 1=1" in s or "union select" in s or "information_schema" in s:
        return "Possible SQL injection payload"

    return None


# Lightweight log parsing for behaviour aggregation
LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+(?P<status>\d{3})',
    re.IGNORECASE,
)

ADMIN_PATH_HINTS = (
    "/wp-admin",
    "/phpmyadmin",
    "/admin",
    "/administrator",
    "/wp-login",
    "/login.php",
    "/config",
    "/setup",
)

LOGIN_HINTS = ("/login", "/signin", "/auth", "/session")


def parse_log_line(line: str) -> Optional[Dict[str, Any]]:
    m = LOG_RE.search(line or "")
    if not m:
        return None
    d = m.groupdict()
    try:
        d["status"] = int(d["status"])
    except Exception:
        d["status"] = None
    d["raw"] = line
    return d


def is_admin_like_path(path: str) -> bool:
    p = (path or "").lower()
    return any(h in p for h in ADMIN_PATH_HINTS)


def is_login_path(path: str) -> bool:
    p = (path or "").lower()
    return any(h in p for h in LOGIN_HINTS)


# Behaviour aggregation (events)
def aggregate_behaviour(lines: List[str]) -> List[Dict[str, Any]]:
    parsed = []
    for ln in lines:
        p = parse_log_line(ln)
        if p:
            parsed.append(p)

    events: List[Dict[str, Any]] = []

    bf_counts = defaultdict(int)
    bf_examples = defaultdict(list)

    scan_paths = defaultdict(set)
    scan_examples = defaultdict(list)

    err_counts = defaultdict(int)
    err_examples = defaultdict(list)

    for p in parsed:
        ip = p.get("ip") or "unknown"
        path = p.get("path") or ""
        st = p.get("status") or 0
        raw = p.get("raw") or ""

        if st == 401 and is_login_path(path):
            bf_counts[ip] += 1
            if len(bf_examples[ip]) < 3:
                bf_examples[ip].append(raw)

        if st == 404 and is_admin_like_path(path):
            scan_paths[ip].add(path)
            if len(scan_examples[ip]) < 3:
                scan_examples[ip].append(raw)

        if 500 <= st <= 599:
            err_counts[ip] += 1
            if len(err_examples[ip]) < 3:
                err_examples[ip].append(raw)

    BF_MIN = 15
    SCAN_MIN_UNIQUE_PATHS = 8
    ERR_MIN = 20

    for ip, c in bf_counts.items():
        if c >= BF_MIN:
            severity = clamp01(0.70 + 0.03 * (c - BF_MIN))
            events.append({
                "type": "brute_force_login",
                "severity": float(severity),
                "summary": f"Brute-force pattern: {c} failed login attempts (401) from {ip}",
                "evidence": "Examples:\n" + "\n".join(bf_examples[ip]),
            })

    for ip, paths in scan_paths.items():
        up = len(paths)
        if up >= SCAN_MIN_UNIQUE_PATHS:
            severity = clamp01(0.65 + 0.04 * (up - SCAN_MIN_UNIQUE_PATHS))
            top_paths = list(paths)[:12]
            events.append({
                "type": "path_scanning",
                "severity": float(severity),
                "summary": f"Path scanning: {up} admin-like 404 paths from {ip}",
                "evidence": "Paths:\n" + "\n".join(top_paths) + "\n\nExamples:\n" + "\n".join(scan_examples[ip]),
            })

    for ip, c in err_counts.items():
        if c >= ERR_MIN:
            severity = clamp01(0.60 + 0.03 * (c - ERR_MIN))
            events.append({
                "type": "error_burst_5xx",
                "severity": float(severity),
                "summary": f"Server error burst: {c} responses 5xx from {ip}",
                "evidence": "Examples:\n" + "\n".join(err_examples[ip]),
            })

    events.sort(key=lambda e: float(e.get("severity", 0.0)), reverse=True)
    return events


def behaviour_risk(events: List[Dict[str, Any]]) -> float:
    if not events:
        return 0.0
    max_sev = max(float(e.get("severity", 0.0)) for e in events)
    count = len(events)
    bump = 0.0
    if count >= 2:
        bump = min(0.10, 0.03 * (count - 1))
    return clamp01(max_sev + bump)


def build_stream_summary(lines: List[str], events: List[Dict[str, Any]]) -> str:
    n = len(lines)

    status_counts = Counter()
    for ln in lines:
        p = parse_log_line(ln)
        if p and isinstance(p.get("status"), int):
            status_counts[p["status"]] += 1

    top_status = status_counts.most_common(6)
    status_line = ", ".join([f"{k}:{v}" for k, v in top_status]) if top_status else "unknown"

    parts = []
    parts.append(f"Stream summary: {n} log lines.")
    parts.append(f"Top status counts: {status_line}.")

    if events:
        parts.append("Detected behaviour events (aggregated):")
        for e in events[:10]:
            sev = float(e.get("severity", 0.0))
            parts.append(f"- {e.get('type')} severity={sev:.2f}: {e.get('summary')}")
    else:
        parts.append("Detected behaviour events: none (heuristics did not trigger).")

    tail = lines[-20:]
    parts.append("Last 20 raw lines sample:")
    parts.append("\n".join(tail))

    return "\n".join(parts)


# GPT explanation (RAG knowledge + history)
def explain_with_gpt(text: str, retrieved: List[Dict[str, Any]]) -> str:
    if client is None:
        return "Explanation unavailable: OPENAI_API_KEY is not set."

    context_blocks = []
    for r in retrieved:
        rid = r.get("id", "unknown")
        rtext = r.get("text", "")
        context_blocks.append(f"Source: {rid}\n{rtext}")
    context = "\n\n---\n\n".join(context_blocks)

    messages = [
        {
            "role": "system",
            "content": (
                "You are a cybersecurity assistant. Explain web server logs clearly and briefly. "
                "Do not invent facts. Use the provided context sources when helpful."
            ),
        },
        {
            "role": "user",
            "content": (
                "Input:\n"
                f"{text}\n\n"
                "Retrieved context:\n"
                f"{context}\n\n"
                "Task:\n"
                "1) In 3-6 sentences explain what is happening and why it could be dangerous.\n"
                "2) Give 5 concrete remediation or investigation steps.\n"
            ),
        },
    ]

    try:
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=messages,
            temperature=0.3,
        )
        return resp.choices[0].message.content.strip()
    except Exception as e:
        print("GPT error:", repr(e))
        return "Explanation unavailable (API error)."


# Core stream processing (shared by paste + upload)
def process_stream_text(content: str, threshold: float, source: str) -> Dict[str, Any]:
    lines_all = normalize_lines(content)
    if len(lines_all) > STREAM_MAX_LINES:
        lines_all = lines_all[-STREAM_MAX_LINES:]

    for ln in lines_all:
        reason = ioc_force_danger(ln)
        if reason:
            knowledge_hits = rag_retrieve(ln, top_k=TOP_K)
            combined_sources = [
                {"id": r["id"], "text": r["text"], "score": r["score"], "kind": "knowledge"}
                for r in knowledge_hits
            ]

            explanation = explain_with_gpt(ln, combined_sources)

            result = {
                "label": "danger",
                "prob_danger": 1.0,
                "threshold": threshold,
                "events": [],
                "summary": f"IOC rule triggered: {reason}\nLine: {ln}",
                "decision_trace": {
                    "mode": source,
                    "rule_triggered": True,
                    "rule_reason": reason,
                    "rule_line": ln,
                    "lines_used": len(lines_all),
                    "stream_max_lines": STREAM_MAX_LINES,
                },
                "sources": [{"id": r["id"], "score": round(float(r["score"]), 4)} for r in combined_sources],
                "explanation": explanation,
            }

            try:
                add_alert({
                    "source": source,
                    "label": "danger",
                    "prob_danger": 1.0,
                    "threshold": float(threshold),
                    "top_event": "ioc_rule",
                    "events": [],
                    "summary": f"IOC rule triggered: {reason}\nLine: {ln}"[:2000],
                    "explanation": explanation[:4000],
                })
            except Exception as e:
                print("Alert save error (IOC):", repr(e))

            return result

    events = aggregate_behaviour(lines_all)
    b_risk = behaviour_risk(events)

    summary_text = build_stream_summary(lines_all, events)

    X_vec = VECTORIZER.transform([summary_text])
    ml_prob = float(CLF.predict_proba(X_vec)[0, 1])

    final_prob = max(b_risk, ml_prob)
    label = "danger" if final_prob >= threshold else "safe"

    # Behaviour override if very strong severity
    max_sev = max([float(e.get("severity", 0.0)) for e in events], default=0.0)
    behaviour_override = False
    if max_sev >= 0.90:
        label = "danger"
        final_prob = max(final_prob, max_sev)
        behaviour_override = True

    result: Dict[str, Any] = {
        "label": label,
        "prob_danger": round(float(final_prob), 4),
        "threshold": threshold,
        "summary": summary_text,
        "events": events[:10],
        "decision_trace": {
            "mode": source,
            "rule_triggered": False,
            "lines_used": len(lines_all),
            "stream_max_lines": STREAM_MAX_LINES,
            "events_found": len(events),
            "behaviour_risk": round(float(b_risk), 4),
            "ml_prob_on_summary": round(float(ml_prob), 4),
            "final_prob": round(float(final_prob), 4),
            "behaviour_override": behaviour_override,
        }
    }

    # Save to incident history only if danger
    if label == "danger":
        raw_tail = "\n".join(lines_all[-50:])
        saved = add_incident(
            EMBEDDER,
            summary_text=summary_text,
            label=label,
            prob_danger=float(result["prob_danger"]),
            threshold=threshold,
            events=events,
            raw_tail=raw_tail,
            source=source,
        )
        result["saved_incident_id"] = saved.get("id")

        similar = search_similar_incidents(EMBEDDER, summary_text, top_k=3)
        result["similar_incidents"] = [
            {
                "id": s.get("id"),
                "score": round(float(s.get("score", 0.0)), 4),
                "label": s.get("label"),
                "prob_danger": s.get("prob_danger"),
            }
            for s in similar
        ]
    else:
        result["similar_incidents"] = []

    # RAG + GPT for danger
    if label == "danger":
        knowledge_hits = rag_retrieve(summary_text, top_k=TOP_K)
        history_hits = search_similar_incidents(EMBEDDER, summary_text, top_k=3)

        combined_sources: List[Dict[str, Any]] = []
        for r in knowledge_hits:
            combined_sources.append({"id": r["id"], "text": r["text"], "score": r["score"], "kind": "knowledge"})

        for s in history_hits:
            combined_sources.append({
                "id": f"incident_{s.get('id')}",
                "text": (
                    f"Past incident summary (label={s.get('label')}, prob_danger={s.get('prob_danger')}):\n"
                    f"{s.get('summary', '')}"
                ),
                "score": float(s.get("score", 0.0)),
                "kind": "history",
            })

        result["sources"] = [{"id": c["id"], "score": round(float(c.get("score", 0.0)), 4)} for c in combined_sources]
        result["explanation"] = explain_with_gpt(summary_text, combined_sources)

        try:
            add_alert({
                "source": source,
                "label": label,
                "prob_danger": float(result["prob_danger"]),
                "threshold": float(threshold),
                "top_event": safe_top_event(events),
                "events": events[:5],
                "summary": summary_text[:2000],
                "explanation": result["explanation"][:4000],
            })
        except Exception as e:
            print("Alert save error:", repr(e))
    else:
        try:
            add_alert({
                "source": source,
                "label": "safe",
                "prob_danger": float(result["prob_danger"]),
                "threshold": float(threshold),
                "top_event": "",
                "events": [],
                "summary": summary_text[:2000],
                "explanation": "",
            })
        except Exception as e:
            print("Alert save error (safe):", repr(e))

    return result


# Routes
@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/api/alerts")
def api_alerts():
    try:
        limit = int(request.args.get("limit", "50"))
    except Exception:
        limit = 50
    limit = max(1, min(500, limit))
    return jsonify({"alerts": get_recent_alerts(limit=limit)})


@app.post("/api/alerts/clear")
def api_alerts_clear():
    clear_alerts()
    return jsonify({"ok": True})


@app.post("/api/classify")
def classify():
    data = request.get_json(silent=True) or {}
    log_line = (data.get("log") or "").strip()
    threshold = clamp_threshold(data.get("threshold", DEFAULT_THRESHOLD))

    if not log_line:
        return jsonify({"error": "Missing 'log'"}), 400

    ioc_reason = ioc_force_danger(log_line)
    if ioc_reason is not None:
        retrieved = rag_retrieve(log_line, top_k=TOP_K)
        explanation = explain_with_gpt(log_line, retrieved)

        try:
            add_alert({
                "source": "single",
                "label": "danger",
                "prob_danger": 1.0,
                "threshold": float(threshold),
                "top_event": "ioc_rule",
                "events": [],
                "summary": f"IOC rule triggered: {ioc_reason}\nLine: {log_line}"[:2000],
                "explanation": explanation[:4000],
            })
        except Exception as e:
            print("Alert save error (single IOC):", repr(e))

        return jsonify({
            "label": "danger",
            "prob_danger": 1.0,
            "threshold": threshold,
            "decision_trace": {"mode": "single", "rule_triggered": True, "rule_reason": ioc_reason},
            "sources": [{"id": r["id"], "score": round(r["score"], 4)} for r in retrieved],
            "explanation": explanation,
        })

    X_vec = VECTORIZER.transform([log_line])
    prob_danger = float(CLF.predict_proba(X_vec)[0, 1])
    pred = 1 if prob_danger >= threshold else 0

    result: Dict[str, Any] = {
        "label": "danger" if pred == 1 else "safe",
        "prob_danger": round(prob_danger, 4),
        "threshold": threshold,
        "decision_trace": {"mode": "single", "rule_triggered": False},
    }

    if pred == 1:
        retrieved = rag_retrieve(log_line, top_k=TOP_K)
        explanation = explain_with_gpt(log_line, retrieved)
        result["sources"] = [{"id": r["id"], "score": round(r["score"], 4)} for r in retrieved]
        result["explanation"] = explanation

        try:
            add_alert({
                "source": "single",
                "label": "danger",
                "prob_danger": float(result["prob_danger"]),
                "threshold": float(threshold),
                "top_event": "ml_single",
                "events": [],
                "summary": log_line[:2000],
                "explanation": explanation[:4000],
            })
        except Exception as e:
            print("Alert save error (single ML):", repr(e))

    return jsonify(result)


@app.post("/api/classify_window")
def classify_window():
    data = request.get_json(silent=True) or {}
    text = (data.get("logs") or "").strip()
    threshold = clamp_threshold(data.get("threshold", DEFAULT_THRESHOLD))

    if not text:
        return jsonify({"error": "Missing 'logs'"}), 400

    lines_all = normalize_lines(text)
    lines = lines_all[-WINDOW_MAX_LINES:]
    window_text = build_window_text(lines, max_lines=WINDOW_MAX_LINES)

    for ln in lines:
        reason = ioc_force_danger(ln)
        if reason:
            retrieved = rag_retrieve(ln, top_k=TOP_K)
            explanation = explain_with_gpt(ln, retrieved)

            try:
                add_alert({
                    "source": "window",
                    "label": "danger",
                    "prob_danger": 1.0,
                    "threshold": float(threshold),
                    "top_event": "ioc_rule",
                    "events": [],
                    "summary": f"IOC rule triggered: {reason}\nLine: {ln}"[:2000],
                    "explanation": explanation[:4000],
                })
            except Exception as e:
                print("Alert save error (window IOC):", repr(e))

            return jsonify({
                "label": "danger",
                "prob_danger": 1.0,
                "threshold": threshold,
                "decision_trace": {
                    "mode": "window",
                    "rule_triggered": True,
                    "rule_reason": reason,
                    "rule_line": ln,
                    "checked_lines": len(lines),
                    "window_max_lines": WINDOW_MAX_LINES,
                },
                "sources": [{"id": r["id"], "score": round(r["score"], 4)} for r in retrieved],
                "explanation": explanation,
            })

    X_vec = VECTORIZER.transform([window_text])
    prob_danger = float(CLF.predict_proba(X_vec)[0, 1])
    pred = 1 if prob_danger >= threshold else 0

    result: Dict[str, Any] = {
        "label": "danger" if pred == 1 else "safe",
        "prob_danger": round(prob_danger, 4),
        "threshold": threshold,
        "decision_trace": {
            "mode": "window",
            "rule_triggered": False,
            "checked_lines": len(lines),
            "used_window": True,
            "window_max_lines": WINDOW_MAX_LINES,
        }
    }

    if pred == 1:
        retrieved = rag_retrieve(window_text, top_k=TOP_K)
        explanation = explain_with_gpt(window_text, retrieved)
        result["sources"] = [{"id": r["id"], "score": round(r["score"], 4)} for r in retrieved]
        result["explanation"] = explanation

        try:
            add_alert({
                "source": "window",
                "label": "danger",
                "prob_danger": float(result["prob_danger"]),
                "threshold": float(threshold),
                "top_event": "ml_window",
                "events": [],
                "summary": window_text[:2000],
                "explanation": explanation[:4000],
            })
        except Exception as e:
            print("Alert save error (window ML):", repr(e))

    return jsonify(result)


@app.post("/api/analyze_stream")
def analyze_stream():
    data = request.get_json(silent=True) or {}
    text = (data.get("logs") or "").strip()
    threshold = clamp_threshold(data.get("threshold", DEFAULT_THRESHOLD))

    if not text:
        return jsonify({"error": "Missing 'logs'"}), 400

    result = process_stream_text(text, threshold=threshold, source="stream")
    return jsonify(result)


@app.post("/api/analyze_stream_file")
def analyze_stream_file():
    if "file" not in request.files:
        return jsonify({"error": "Missing file"}), 400

    f = request.files["file"]
    content = f.read().decode("utf-8", errors="ignore")
    threshold = clamp_threshold(request.form.get("threshold", DEFAULT_THRESHOLD))

    result = process_stream_text(content, threshold=threshold, source="stream_file")
    return jsonify(result)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)