# Evaluation of the RAG + LLM explanation layer (Section 5.5).
# Compares explanations generated with and without RAG context across clarity,
# relevance, grounding, and remediation quality metrics.

import os, sys, json, re, warnings
warnings.filterwarnings("ignore")

os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as APP

# Domain-specific technical terms list
TECHNICAL_TERMS = [
    "brute force", "brute-force", "rate limit", "rate-limit",
    "account lockout", "ip block", "ip ban", "firewall",
    "intrusion detection", "ids", "siem", "log monitoring",
    "multi-factor", "mfa", "two-factor", "2fa",
    "fail2ban", "authentication", "credential",
    "sql injection", "union select", "parameteris", "parameteriz",
    "prepared statement", "input validation", "sanitiz",
    "xss", "cross-site", "content security policy", "csp",
    "output encoding", "httponly", "directory traversal",
    "path traversal", "access control", "privilege",
    "ssrf", "metadata", "server-side request",
    "waf", "web application firewall",
]


def count_remediation_steps(text: str) -> int:
    """Count numbered or bulleted remediation steps in the text."""
    lines = text.split("\n")
    count = 0
    for line in lines:
        stripped = line.strip()
        # numbered: "1.", "2)", "Step 1:", etc.
        if re.match(r"^(\d+[\.\)]|Step\s+\d+[:.])", stripped, re.IGNORECASE):
            count += 1
        # bulleted: "- ", "• ", "* "
        elif re.match(r"^[-•*]\s+\w", stripped):
            count += 1
    return count


def count_technical_terms(text: str) -> int:
    """Count how many domain-specific terms appear in the text."""
    text_lower = text.lower()
    found = set()
    for term in TECHNICAL_TERMS:
        if term in text_lower:
            found.add(term)
    return len(found)


def names_attack_type(text: str, keywords: list) -> bool:
    """Check if the explanation explicitly names the attack type."""
    text_lower = text.lower()
    return any(kw.lower() in text_lower for kw in keywords)


def word_count(text: str) -> int:
    return len(text.split())


def explain_without_rag(text: str) -> str:
    """Call GPT with no retrieved context."""
    return APP.explain_with_gpt(text, [])


def explain_with_rag(text: str) -> tuple:
    """Retrieve context then call GPT. Returns (explanation, retrieved_chunks)."""
    retrieved = APP.rag_retrieve(text, top_k=APP.TOP_K)
    explanation = APP.explain_with_gpt(text, retrieved)
    return explanation, retrieved


# Test scenarios
SCENARIOS = [
    {
        "name": "Brute-Force Login Attack",
        "attack_keywords": ["brute force", "brute-force", "credential", "authentication"],
        "input_text": (
            "Stream summary: 20 log lines.\n"
            "Top status counts: 401:20.\n"
            "Detected behaviour events (aggregated):\n"
            "- brute_force_login severity=0.85: "
            "Brute-force pattern: 20 failed login attempts (401) from 5.5.5.5\n"
            "Last 20 raw lines sample:\n"
            + "\n".join([
                f"5.5.5.5 - - [20/Apr/2026:10:00:{i:02d} +0000] "
                f'"POST /login HTTP/1.1" 401 128'
                for i in range(20)
            ])
        ),
    },
    {
        "name": "SQL Injection Attempt",
        "attack_keywords": ["sql injection", "sql", "union select", "database"],
        "input_text": (
            '192.168.1.10 - - [20/Apr/2026:10:00:00 +0000] '
            '"GET /items?id=1 UNION SELECT username,password FROM users HTTP/1.1" 200 512\n'
            "IOC rule triggered: Possible SQL injection payload"
        ),
    },
]


# Run evaluation
print("=" * 70)
print("  RAG + LLM EXPLANATION EVALUATION  (Section 5.5)")
print("=" * 70)

if APP.client is None:
    print("\n⚠  WARNING: OPENAI_API_KEY not set.")
    print("   Explanations will show fallback text.")
    print("   Set the key and re-run for real GPT output.\n")

all_results = []

for sc in SCENARIOS:
    print(f"\n{'─'*70}")
    print(f"  SCENARIO: {sc['name']}")
    print(f"{'─'*70}")

    # Generate both explanations
    exp_no_rag               = explain_without_rag(sc["input_text"])
    exp_with_rag, retrieved  = explain_with_rag(sc["input_text"])

    # Compute metrics
    metrics_no_rag = {
        "word_count":        word_count(exp_no_rag),
        "remediation_steps": count_remediation_steps(exp_no_rag),
        "technical_terms":   count_technical_terms(exp_no_rag),
        "names_attack":      names_attack_type(exp_no_rag, sc["attack_keywords"]),
        "sources_cited":     0,
    }
    metrics_rag = {
        "word_count":        word_count(exp_with_rag),
        "remediation_steps": count_remediation_steps(exp_with_rag),
        "technical_terms":   count_technical_terms(exp_with_rag),
        "names_attack":      names_attack_type(exp_with_rag, sc["attack_keywords"]),
        "sources_cited":     len(retrieved),
    }

    print(f"\n  INPUT (first 200 chars):")
    print(f"  {sc['input_text'][:200].replace(chr(10), ' ')}")

    print(f"\n  ── WITHOUT RAG ──────────────────────────────────────")
    print(f"  {exp_no_rag[:600]}")
    print(f"\n  Metrics: words={metrics_no_rag['word_count']}  "
          f"steps={metrics_no_rag['remediation_steps']}  "
          f"terms={metrics_no_rag['technical_terms']}  "
          f"names_attack={metrics_no_rag['names_attack']}")

    print(f"\n  ── WITH RAG ─────────────────────────────────────────")
    print(f"  Retrieved {len(retrieved)} chunks:")
    for r in retrieved:
        print(f"    • [{r['id']}]  score={r['score']:.3f}  "
              f"{r['text'][:80].replace(chr(10),' ')}...")
    print(f"\n  {exp_with_rag[:600]}")
    print(f"\n  Metrics: words={metrics_rag['word_count']}  "
          f"steps={metrics_rag['remediation_steps']}  "
          f"terms={metrics_rag['technical_terms']}  "
          f"names_attack={metrics_rag['names_attack']}  "
          f"sources={metrics_rag['sources_cited']}")

    all_results.append({
        "scenario":       sc["name"],
        "no_rag":         exp_no_rag,
        "with_rag":       exp_with_rag,
        "retrieved":      retrieved,
        "metrics_no_rag": metrics_no_rag,
        "metrics_rag":    metrics_rag,
    })


# Table 5.6
print("\n\n" + "=" * 70)
print("  TABLE 5.6 — QUANTITATIVE COMPARISON: WITHOUT vs WITH RAG")
print("=" * 70)

header = f"{'Metric':<28} {'Without RAG':>14} {'With RAG':>14} {'Δ':>8}"
print(header)
print("-" * 68)

metric_labels = {
    "word_count":        "Word count",
    "remediation_steps": "Remediation steps",
    "technical_terms":   "Domain-specific terms",
    "names_attack":      "Names attack type",
    "sources_cited":     "Retrieved sources used",
}

# Average across scenarios
for metric, label in metric_labels.items():
    vals_no  = [r["metrics_no_rag"][metric] for r in all_results]
    vals_rag = [r["metrics_rag"][metric]    for r in all_results]

    # Format booleans
    if isinstance(vals_no[0], bool):
        disp_no  = f"{sum(vals_no)}/{len(vals_no)} scenarios"
        disp_rag = f"{sum(vals_rag)}/{len(vals_rag)} scenarios"
        delta    = f"+{sum(vals_rag)-sum(vals_no)}"
    else:
        avg_no  = sum(vals_no)  / len(vals_no)
        avg_rag = sum(vals_rag) / len(vals_rag)
        disp_no  = f"{avg_no:.1f}"
        disp_rag = f"{avg_rag:.1f}"
        delta    = f"+{avg_rag - avg_no:.1f}" if avg_rag >= avg_no else f"{avg_rag - avg_no:.1f}"

    print(f"{label:<28} {disp_no:>14} {disp_rag:>14} {delta:>8}")

print("=" * 70)


# Figure 5.9 - Retrieved chunks
print("\n\n" + "=" * 70)
print("  FIGURE 5.9 — RETRIEVED KNOWLEDGE CHUNKS (SQL Injection scenario)")
print("=" * 70)
sqli = next(r for r in all_results if "SQL" in r["scenario"])
for i, chunk in enumerate(sqli["retrieved"], 1):
    print(f"\n  Chunk {i}:  [{chunk['id']}]  similarity score = {chunk['score']:.4f}")
    print(f"  {chunk['text'][:300].replace(chr(10), ' | ')}")


# Save outputs
from pathlib import Path
import pandas as pd

out_dir = Path("model_comparison_results")
out_dir.mkdir(exist_ok=True)

# Full text comparison JSON
with open(out_dir / "rag_evaluation_full.json", "w") as f:
    json.dump([{
        "scenario":   r["scenario"],
        "no_rag":     r["no_rag"],
        "with_rag":   r["with_rag"],
        "retrieved":  r["retrieved"],
        "metrics_no_rag": r["metrics_no_rag"],
        "metrics_rag":    r["metrics_rag"],
    } for r in all_results], f, indent=2)

# Metrics CSV
rows = []
for r in all_results:
    for condition, m in [("without_rag", r["metrics_no_rag"]),
                         ("with_rag",    r["metrics_rag"])]:
        row = {"scenario": r["scenario"], "condition": condition}
        row.update(m)
        rows.append(row)
pd.DataFrame(rows).to_csv(out_dir / "rag_metrics.csv", index=False)

print(f"\n\nSaved: {out_dir}/rag_evaluation_full.json")
print(f"Saved: {out_dir}/rag_metrics.csv")
print("\nDone.")
