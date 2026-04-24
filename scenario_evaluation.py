# Scenario-based evaluation of the full detection pipeline (Section 5.4).
# Runs each scenario through ML-only and full pipeline (IOC + behaviour + ML fusion)
# to show that the hybrid system detects patterns that ML alone misses.

import os, sys, json, warnings
warnings.filterwarnings("ignore")

os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as APP

def ml_only_classify(log_line: str, threshold: float = 0.55) -> dict:
    """Run only the ML classifier on a single log line (no IOC, no behaviour)."""
    vec = APP.VECTORIZER.transform([log_line])
    prob = float(APP.CLF.predict_proba(vec)[0, 1])
    label = "danger" if prob >= threshold else "safe"
    return {"label": label, "prob_danger": round(prob, 4)}


def full_pipeline(logs: str, threshold: float = 0.55) -> dict:
    """Run the complete hybrid pipeline."""
    result = APP.process_stream_text(logs, threshold=threshold, source="scenario_eval")
    # Strip explanation/sources for cleaner display
    return {
        "label":          result["label"],
        "prob_danger":    result["prob_danger"],
        "rule_triggered": result["decision_trace"].get("rule_triggered", False),
        "events":         [e["type"] for e in result.get("events", [])],
        "behaviour_risk": result["decision_trace"].get("behaviour_risk", 0.0),
        "ml_prob":        result["decision_trace"].get("ml_prob_on_summary", None),
        "lines_used":     result["decision_trace"].get("lines_used", 1),
    }


def make_log(ip, path, status, idx=0, method="GET"):
    return (f'{ip} - - [20/Apr/2026:10:00:{idx:02d} +0000] '
            f'"{method} {path} HTTP/1.1" {status} 256')


SCENARIOS = {}

# 1. Normal traffic
SCENARIOS["Normal Traffic"] = {
    "description": "10 normal GET requests from different IPs (200 OK)",
    "representative_line": make_log("10.0.0.1", "/home", 200),
    "logs": "\n".join([
        make_log(f"10.0.0.{i}", "/home", 200, i) for i in range(10)
    ]),
    "expected": "safe",
    "expected_component": "None (all layers agree: safe)",
}

# 2. Brute-force login
SCENARIOS["Brute-Force Login"] = {
    "description": "20 failed POST /login (401) from single IP — classic brute force",
    "representative_line": make_log("5.5.5.5", "/login", 401, method="POST"),
    "logs": "\n".join([
        make_log("5.5.5.5", "/login", 401, i, method="POST") for i in range(20)
    ]),
    "expected": "danger",
    "expected_component": "Behaviour aggregation (brute_force_login)",
}

# 3. Path scanning
SCENARIOS["Path Scanning"] = {
    "description": "8 unique admin-path 404s from single IP — scanning for vulnerabilities",
    "representative_line": make_log("6.6.6.6", "/wp-admin", 404),
    "logs": "\n".join([
        make_log("6.6.6.6", p, 404, i) for i, p in enumerate([
            "/wp-admin", "/phpmyadmin", "/admin", "/administrator",
            "/wp-login", "/login.php", "/config", "/setup",
        ])
    ]),
    "expected": "danger",
    "expected_component": "Behaviour aggregation (path_scanning)",
}

# 4. 5xx Error Burst
SCENARIOS["5xx Error Burst"] = {
    "description": "25 server errors (500) from single IP — possible DoS or misconfiguration probe",
    "representative_line": make_log("7.7.7.7", "/api/data", 500),
    "logs": "\n".join([
        make_log("7.7.7.7", "/api/data", 500, i) for i in range(25)
    ]),
    "expected": "danger",
    "expected_component": "Behaviour aggregation (error_burst_5xx)",
}

# 5. IOC-triggered — SQL injection
SCENARIOS["IOC: SQL Injection"] = {
    "description": "Single request containing UNION SELECT — IOC hard rule",
    "representative_line": (
        '192.168.1.10 - - [20/Apr/2026:10:00:00 +0000] '
        '"GET /items?id=1 UNION SELECT username,password FROM users HTTP/1.1" 200 512'
    ),
    "logs": (
        '192.168.1.10 - - [20/Apr/2026:10:00:00 +0000] '
        '"GET /items?id=1 UNION SELECT username,password FROM users HTTP/1.1" 200 512'
    ),
    "expected": "danger",
    "expected_component": "IOC rule engine (SQL injection pattern)",
}

# 6. IOC-triggered — XSS
SCENARIOS["IOC: XSS Attack"] = {
    "description": "Single request with <script> payload — IOC hard rule",
    "representative_line": (
        '203.0.113.5 - - [20/Apr/2026:10:00:00 +0000] '
        '"GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 200 128'
    ),
    "logs": (
        '203.0.113.5 - - [20/Apr/2026:10:00:00 +0000] '
        '"GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 200 128'
    ),
    "expected": "danger",
    "expected_component": "IOC rule engine (XSS pattern)",
}


# Run evaluation
print("=" * 70)
print("  SCENARIO-BASED PIPELINE EVALUATION  (Section 5.4)")
print("=" * 70)

table_rows = []

for scenario_name, sc in SCENARIOS.items():
    print(f"\n{'─'*70}")
    print(f"  SCENARIO: {scenario_name}")
    print(f"  {sc['description']}")
    print(f"{'─'*70}")

    ml  = ml_only_classify(sc["representative_line"])
    sys_result = full_pipeline(sc["logs"])

    correct_ml   = ml["label"]  == sc["expected"]
    correct_full = sys_result["label"] == sc["expected"]

    print(f"  ML-only  (single line):  label={ml['label']:<8}  prob={ml['prob_danger']:.4f}  "
          f"correct={'✓' if correct_ml else '✗'}")
    print(f"  Full pipeline:           label={sys_result['label']:<8}  prob={sys_result['prob_danger']:.4f}  "
          f"correct={'✓' if correct_full else '✗'}")
    print(f"  IOC triggered: {sys_result['rule_triggered']}")
    print(f"  Events:        {sys_result['events'] or 'none'}")
    print(f"  Behaviour risk:{sys_result['behaviour_risk']}")
    print(f"  ML prob (summary): {sys_result['ml_prob']}")
    print(f"  Expected component: {sc['expected_component']}")

    table_rows.append({
        "Scenario":              scenario_name,
        "Description":           sc["description"],
        "Expected":              sc["expected"],
        "ML-only label":         ml["label"],
        "ML-only prob":          ml["prob_danger"],
        "ML-only correct":       "✓" if correct_ml   else "✗",
        "Full pipeline label":   sys_result["label"],
        "Full pipeline prob":    sys_result["prob_danger"],
        "Full pipeline correct": "✓" if correct_full else "✗",
        "Triggered by":          (
            "IOC rule"               if sys_result["rule_triggered"]
            else (sys_result["events"][0] if sys_result["events"] else "ML classifier")
        ),
    })

# Summary table
print("\n\n" + "=" * 70)
print("  TABLE 5.5 — SCENARIO EVALUATION SUMMARY")
print("=" * 70)
print(f"{'Scenario':<24} {'Expected':<8} {'ML-only':<14} {'Full Pipeline':<14} {'Triggered by'}")
print("-" * 90)
for r in table_rows:
    ml_str   = f"{r['ML-only label']} ({r['ML-only prob']:.2f}) {r['ML-only correct']}"
    full_str = f"{r['Full pipeline label']} ({r['Full pipeline prob']:.2f}) {r['Full pipeline correct']}"
    print(f"{r['Scenario']:<24} {r['Expected']:<8} {ml_str:<22} {full_str:<22} {r['Triggered by']}")
print("=" * 70)

ml_correct   = sum(1 for r in table_rows if r["ML-only correct"]   == "✓")
full_correct = sum(1 for r in table_rows if r["Full pipeline correct"] == "✓")
print(f"\nML-only correct:    {ml_correct}/{len(table_rows)}")
print(f"Full pipeline correct: {full_correct}/{len(table_rows)}")

# Save table
import pandas as pd
from pathlib import Path

out_dir = Path("model_comparison_results")
out_dir.mkdir(exist_ok=True)
pd.DataFrame(table_rows).to_csv(out_dir / "scenario_evaluation.csv", index=False)
print(f"\nSaved: {out_dir}/scenario_evaluation.csv")

# Figure 5.7 — example full pipeline JSON output
print("\n\n" + "=" * 70)
print("  FIGURE 5.7 — EXAMPLE FULL PIPELINE OUTPUT (Brute-Force scenario)")
print("=" * 70)

bf_logs = SCENARIOS["Brute-Force Login"]["logs"]
bf_result = APP.process_stream_text(bf_logs, threshold=0.55, source="scenario_eval")

figure_output = {
    "label":       bf_result["label"],
    "prob_danger": bf_result["prob_danger"],
    "threshold":   bf_result["threshold"],
    "events": [
        {
            "type":     e["type"],
            "severity": e["severity"],
            "summary":  e["summary"],
        }
        for e in bf_result.get("events", [])[:3]
    ],
    "decision_trace": bf_result["decision_trace"],
    "explanation": bf_result.get("explanation", "(GPT explanation would appear here)")[:300],
}

print(json.dumps(figure_output, indent=2))

# Save figure JSON
with open(out_dir / "figure_5_7_example_output.json", "w") as f:
    json.dump(figure_output, f, indent=2)
print(f"\nSaved: {out_dir}/figure_5_7_example_output.json")
