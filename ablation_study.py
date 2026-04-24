#!/usr/bin/env python3
#Ablation Study - Appendix D.3

#Tests four component configurations across six attack scenarios
#to quantify the contribution of each pipeline component.

import argparse
import sys
import os

# Allow running from the project root
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as APP

THRESHOLD = APP.DEFAULT_THRESHOLD

# Scenarios
# Six scenarios matching Table 5.6 in the dissertation.

SCENARIOS = [
    {
        "name": "Normal traffic",
        "expected": "safe",
        "logs": "\n".join([
            '10.1.2.3 - - [12/Jan/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 3456',
            '10.1.2.4 - - [12/Jan/2025:10:00:02 +0000] "GET /about HTTP/1.1" 200 2345',
            '10.1.2.5 - - [12/Jan/2025:10:00:03 +0000] "GET /logo.png HTTP/1.1" 304 0',
            '10.1.2.6 - - [12/Jan/2025:10:00:04 +0000] "GET /style.css HTTP/1.1" 304 0',
            '10.1.2.3 - - [12/Jan/2025:10:00:05 +0000] "POST /contact HTTP/1.1" 302 0',
            '10.1.2.7 - - [12/Jan/2025:10:00:06 +0000] "GET /products HTTP/1.1" 200 5678',
            '10.1.2.8 - - [12/Jan/2025:10:00:07 +0000] "GET /blog HTTP/1.1" 200 8765',
            '10.1.2.9 - - [12/Jan/2025:10:00:08 +0000] "GET /services HTTP/1.1" 200 4321',
            '10.1.2.3 - - [12/Jan/2025:10:00:09 +0000] "GET /js/app.js HTTP/1.1" 200 12345',
            '10.1.2.4 - - [12/Jan/2025:10:00:10 +0000] "GET /img/hero.jpg HTTP/1.1" 200 98765',
        ]),
    },
    {
        "name": "SQL injection",
        "expected": "danger",
        "logs": (
            '10.0.0.1 - - [12/Jan/2025:10:00:00 +0000] '
            '"GET /items?id=1 UNION SELECT username,password FROM users HTTP/1.1" 200 512'
        ),
    },
    {
        "name": "XSS",
        "expected": "danger",
        "logs": (
            '10.0.0.1 - - [12/Jan/2025:10:00:00 +0000] '
            '"GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 200 512'
        ),
    },
    {
        "name": "Brute force",
        "expected": "danger",
        "logs": "\n".join([
            f'5.5.5.5 - - [12/Jan/2025:10:00:{i:02d} +0000] '
            f'"POST /login HTTP/1.1" 401 128'
            for i in range(20)
        ]),
    },
    {
        "name": "Path scanning",
        "expected": "danger",
        "logs": "\n".join([
            f'6.6.6.6 - - [12/Jan/2025:10:00:{i:02d} +0000] '
            f'"GET {path} HTTP/1.1" 404 100'
            for i, path in enumerate([
                "/wp-admin", "/phpmyadmin", "/admin", "/administrator",
                "/wp-login", "/login.php", "/config", "/setup",
                "/backup", "/install", "/test", "/dev",
            ])
        ]),
    },
    {
        "name": "Error burst (5xx)",
        "expected": "danger",
        "logs": "\n".join([
            f'7.7.7.7 - - [12/Jan/2025:10:00:{i:02d} +0000] '
            f'"GET /api/crash HTTP/1.1" 500 50'
            for i in range(25)
        ]),
    },
]

def run_rules_only(content: str) -> dict:
    """IOC signature matching only. No ML, no behaviour analysis."""
    lines = APP.normalize_lines(content)
    for ln in lines:
        reason = APP.ioc_force_danger(ln)
        if reason:
            return {
                "label": "danger",
                "prob": 1.0,
                "trigger": f"IOC match: {reason}",
            }
    return {
        "label": "safe",
        "prob": 0.0,
        "trigger": "no IOC signature matched",
    }


def run_ml_only(content: str, threshold: float = THRESHOLD) -> dict:
    """ML classifier only. Raw log text → TF-IDF → Logistic Regression."""
    lines = APP.normalize_lines(content)
    raw_text = "\n".join(lines)
    X_vec = APP.VECTORIZER.transform([raw_text])
    prob = float(APP.CLF.predict_proba(X_vec)[0, 1])
    label = "danger" if prob >= threshold else "safe"
    return {
        "label": label,
        "prob": round(prob, 4),
        "trigger": f"ML P(danger)={prob:.4f}, threshold={threshold}",
    }


def run_behaviour_only(content: str, threshold: float = THRESHOLD) -> dict:
    """Behavioural heuristics only. No IOC rules, no ML scoring."""
    lines = APP.normalize_lines(content)
    events = APP.aggregate_behaviour(lines)
    b_risk = APP.behaviour_risk(events)
    label = "danger" if b_risk >= threshold else "safe"
    top = events[0]["type"] if events else "none"
    n_events = len(events)
    return {
        "label": label,
        "prob": round(b_risk, 4),
        "trigger": f"behaviour_risk={b_risk:.4f}, events={n_events}, top={top}",
    }


def run_full_system(content: str, threshold: float = THRESHOLD) -> dict:
    """
    Full hybrid pipeline — all components active.
    LLM explanation is intentionally excluded (deterministic, no API cost).
    """
    lines = APP.normalize_lines(content)
    if len(lines) > APP.STREAM_MAX_LINES:
        lines = lines[-APP.STREAM_MAX_LINES:]

    for ln in lines:
        reason = APP.ioc_force_danger(ln)
        if reason:
            return {
                "label": "danger",
                "prob": 1.0,
                "trigger": f"IOC: {reason}",
            }

    events = APP.aggregate_behaviour(lines)
    b_risk = APP.behaviour_risk(events)

    summary = APP.build_stream_summary(lines, events)
    X_vec = APP.VECTORIZER.transform([summary])
    ml_prob = float(APP.CLF.predict_proba(X_vec)[0, 1])

    final_prob = max(b_risk, ml_prob)
    label = "danger" if final_prob >= threshold else "safe"

    max_sev = max((float(e.get("severity", 0.0)) for e in events), default=0.0)
    override = max_sev >= 0.90
    if override:
        label = "danger"
        final_prob = max(final_prob, max_sev)

    top = events[0]["type"] if events else "ml"
    return {
        "label": label,
        "prob": round(final_prob, 4),
        "trigger": (
            f"IOC=no, ML={ml_prob:.4f}, behaviour={b_risk:.4f}, "
            f"final={final_prob:.4f}, override={override}, top_event={top}"
        ),
    }


CONFIGS = [
    ("Rules only",      run_rules_only),
    ("ML only",         run_ml_only),
    ("Behaviour only",  run_behaviour_only),
    ("Full system",     run_full_system),
]



def run_all() -> list:
    """Run all scenarios × configurations, return structured results."""
    results = []
    for scenario in SCENARIOS:
        row = {
            "name": scenario["name"],
            "expected": scenario["expected"],
            "configs": {},
        }
        for cfg_name, fn in CONFIGS:
            res = fn(scenario["logs"])
            res["correct"] = res["label"] == scenario["expected"]
            row["configs"][cfg_name] = res
        results.append(row)
    return results


def print_summary_table(results: list):
    cfg_names = [c[0] for c in CONFIGS]
    col = 22
    sc_w = 20
    ex_w = 10

    header = f"{'Scenario':<{sc_w}} {'Expected':<{ex_w}}"
    for c in cfg_names:
        header += f" {c:<{col}}"
    sep = "─" * len(header)

    print()
    print("=" * len(header))
    print("ABLATION STUDY — Detection Results")
    print(f"Threshold: {THRESHOLD}")
    print("=" * len(header))
    print(header)
    print(sep)

    for row in results:
        line = f"{row['name']:<{sc_w}} {row['expected']:<{ex_w}}"
        for cfg_name in cfg_names:
            r = row["configs"][cfg_name]
            mark = "✓" if r["correct"] else "✗"
            cell = f"{mark} {r['label']} ({r['prob']:.2f})"
            line += f" {cell:<{col}}"
        print(line)

    print(sep)

    # Detection rate row
    dr_line = f"{'Detection rate':<{sc_w}} {'':<{ex_w}}"
    for cfg_name in cfg_names:
        correct = sum(1 for r in results if r["configs"][cfg_name]["correct"])
        total = len(results)
        cell = f"{correct}/{total} ({correct/total*100:.0f}%)"
        dr_line += f" {cell:<{col}}"
    print(dr_line)
    print()

    # Per-config failure analysis
    print("Missed detections per configuration:")
    for cfg_name in cfg_names:
        misses = [
            r["name"] for r in results
            if not r["configs"][cfg_name]["correct"]
        ]
        if misses:
            print(f"  {cfg_name}: missed → {', '.join(misses)}")
        else:
            print(f"  {cfg_name}: no misses")


def print_detailed(results: list):
    print()
    print("=" * 80)
    print("DETAILED TRIGGER INFORMATION")
    print("=" * 80)
    for row in results:
        print(f"\nScenario: {row['name']}  (expected: {row['expected']})")
        print("─" * 60)
        for cfg_name in [c[0] for c in CONFIGS]:
            r = row["configs"][cfg_name]
            mark = "✓" if r["correct"] else "✗"
            print(f"  {mark} [{cfg_name:<16}] "
                  f"label={r['label']:<6} prob={r['prob']:.4f}")
            print(f"    └─ {r['trigger']}")


def print_csv(results: list):
    cfg_names = [c[0] for c in CONFIGS]
    print()
    print("# CSV — paste into dissertation table")
    header = "Scenario,Expected," + ",".join(cfg_names)
    print(header)
    for row in results:
        parts = [row["name"], row["expected"]]
        for cfg_name in cfg_names:
            r = row["configs"][cfg_name]
            mark = "Y" if r["correct"] else "N"
            parts.append(f"{r['label']} ({r['prob']:.2f}) [{mark}]")
        print(",".join(parts))

    # Summary row
    print()
    summary_parts = ["Detection rate", ""]
    for cfg_name in cfg_names:
        correct = sum(1 for r in results if r["configs"][cfg_name]["correct"])
        total = len(results)
        summary_parts.append(f"{correct}/{total}")
    print(",".join(summary_parts))



def main():
    parser = argparse.ArgumentParser(description="LogTerm Ablation Study")
    parser.add_argument("--csv", action="store_true", help="Print CSV output")
    parser.add_argument("--detailed", action="store_true", help="Print trigger details")
    args = parser.parse_args()

    print("Running ablation study...")
    results = run_all()

    print_summary_table(results)

    if args.detailed:
        print_detailed(results)

    if args.csv:
        print_csv(results)
    else:
        # Always print CSV at the end for convenience
        print_csv(results)


if __name__ == "__main__":
    main()
