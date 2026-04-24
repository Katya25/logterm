#!/usr/bin/env python3
#Real-World Log Evaluation — Appendix D.3

#Evaluates the detection pipeline on three public HTTP log datasets
#not used during training. GPT/LLM excluded; detection only.

#Sources:
#  1. elastic/examples — normal web traffic (semicomplete.com, 2015)
#  2. ocatak/apache-http-logs (acunetix) — Acunetix web vulnerability scanner
#  3. ocatak/apache-http-logs (w3af) — w3af web attack framework

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as APP

THRESHOLD   = APP.DEFAULT_THRESHOLD 
BATCH_SIZE  = 100                   
DATA_DIR    = "data/realworld"

DATASETS = [
    {
        "name":     "Elastic — Normal Web Traffic",
        "file":     f"{DATA_DIR}/elastic_normal.log",
        "source":   "elastic/examples (github.com/elastic/examples)",
        "expected": "safe",
        "note":     "Real browsing traffic from semicomplete.com (2015). No attacks expected.",
    },
    {
        "name":     "Ocatak — Acunetix Scanner",
        "file":     f"{DATA_DIR}/ocatak_acunetix.log",
        "source":   "ocatak/apache-http-logs (github.com/ocatak/apache-http-logs)",
        "expected": "danger",
        "note":     "Acunetix commercial web vulnerability scanner. Triggers admin path scanning and error bursts.",
    },
    {
        "name":     "Ocatak — w3af Attack Framework",
        "file":     f"{DATA_DIR}/ocatak_w3af.log",
        "source":   "ocatak/apache-http-logs (github.com/ocatak/apache-http-logs)",
        "expected": "danger",
        "note":     "w3af web attack framework. Scanner UA + repeated probes.",
    },
]


def run_pipeline(lines: list) -> dict:
    if len(lines) > APP.STREAM_MAX_LINES:
        lines = lines[-APP.STREAM_MAX_LINES:]

    for ln in lines:
        reason = APP.ioc_force_danger(ln)
        if reason:
            return {"label": "danger", "prob": 1.0,
                    "trigger": "ioc", "trigger_detail": reason,
                    "events": [], "ioc_line": ln[:120]}

    events   = APP.aggregate_behaviour(lines)
    b_risk   = APP.behaviour_risk(events)
    summary  = APP.build_stream_summary(lines, events)
    X_vec    = APP.VECTORIZER.transform([summary])
    ml_prob  = float(APP.CLF.predict_proba(X_vec)[0, 1])
    final    = max(b_risk, ml_prob)

    max_sev = max((float(e.get("severity", 0.0)) for e in events), default=0.0)
    if max_sev >= 0.90:
        final = max(final, max_sev)

    label = "danger" if final >= THRESHOLD else "safe"
    top   = events[0]["type"] if events else "none"

    return {
        "label":          label,
        "prob":           round(final, 4),
        "trigger":        "behaviour" if b_risk >= ml_prob else "ml",
        "trigger_detail": f"ml={ml_prob:.3f} behaviour={b_risk:.3f} top_event={top}",
        "events":         events,
        "ioc_line":       None,
    }


def process_dataset(ds: dict) -> dict:
    with open(ds["file"], encoding="utf-8", errors="ignore") as f:
        all_lines = [ln.strip() for ln in f if ln.strip()]

    batches = [all_lines[i:i+BATCH_SIZE] for i in range(0, len(all_lines), BATCH_SIZE)]

    results       = [run_pipeline(b) for b in batches]
    danger_count  = sum(1 for r in results if r["label"] == "danger")
    safe_count    = len(results) - danger_count
    probs         = [r["prob"] for r in results]
    mean_prob     = sum(probs) / len(probs)

    # IOC verification: count lines with known attack signatures
    ioc_hits = []
    for ln in all_lines:
        reason = APP.ioc_force_danger(ln)
        if reason:
            ioc_hits.append((ln[:100], reason))

    # Behaviour events across ALL lines (single pass for summary)
    all_events = APP.aggregate_behaviour(all_lines[:APP.STREAM_MAX_LINES])

    danger_example = None
    for r in results:
        if r["label"] == "danger":
            danger_example = r
            break

    return {
        "name":          ds["name"],
        "source":        ds["source"],
        "expected":      ds["expected"],
        "note":          ds["note"],
        "total_lines":   len(all_lines),
        "total_batches": len(batches),
        "danger_batches":danger_count,
        "safe_batches":  safe_count,
        "danger_rate":   danger_count / len(batches),
        "mean_prob":     round(mean_prob, 4),
        "ioc_hits":      len(ioc_hits),
        "ioc_examples":  ioc_hits[:3],
        "top_events":    all_events[:3],
        "danger_example":danger_example,
        "correct":       (danger_count > safe_count) == (ds["expected"] == "danger")
                         if ds["expected"] == "danger"
                         else (safe_count > danger_count),
    }


def print_summary(results: list):
    print()
    print("=" * 100)
    print("REAL-WORLD LOG EVALUATION — LogTerm (no GPT)")
    print(f"Batch size: {BATCH_SIZE} lines  |  Threshold: {THRESHOLD}")
    print("=" * 100)

    hdr = f"{'Dataset':<35} {'Lines':>7} {'Batches':>8} {'Danger':>8} {'Safe':>6} {'Danger%':>8} {'Mean P':>8} {'IOC hits':>9} {'Expected':>9} {'OK':>4}"
    print(hdr)
    print("-" * len(hdr))

    for r in results:
        ok = "✓" if r["correct"] else "✗"
        print(
            f"{r['name']:<35} {r['total_lines']:>7,} {r['total_batches']:>8} "
            f"{r['danger_batches']:>8} {r['safe_batches']:>6} "
            f"{r['danger_rate']*100:>7.1f}% {r['mean_prob']:>8.4f} "
            f"{r['ioc_hits']:>9} {r['expected']:>9} {ok:>4}"
        )

    print()


def print_detail(results: list):
    print("=" * 100)
    print("DETAILED ANALYSIS PER DATASET")
    print("=" * 100)

    for r in results:
        print(f"\n{'─'*70}")
        print(f"Dataset : {r['name']}")
        print(f"Source  : {r['source']}")
        print(f"Note    : {r['note']}")
        print(f"Lines   : {r['total_lines']:,}  |  Batches: {r['total_batches']}  |  Batch size: {BATCH_SIZE}")
        print(f"Result  : {r['danger_batches']}/{r['total_batches']} batches → danger "
              f"({r['danger_rate']*100:.1f}%)  |  mean P(danger)={r['mean_prob']:.4f}")

        if r["ioc_hits"] > 0:
            print(f"\nIOC matches: {r['ioc_hits']} lines with known attack signatures")
            for line, reason in r["ioc_examples"]:
                print(f"  [{reason}]")
                print(f"    {line}")
        else:
            print(f"\nIOC matches: none")

        if r["top_events"]:
            print(f"\nBehaviour events detected (full log pass):")
            for e in r["top_events"]:
                print(f"  - {e['type']} severity={e['severity']:.2f}: {e['summary']}")
        else:
            print(f"\nBehaviour events: none")

        if r["danger_example"] and r["danger_example"]["trigger_detail"]:
            print(f"\nExample danger decision: {r['danger_example']['trigger_detail']}")
            if r["danger_example"].get("ioc_line"):
                print(f"  Triggering line: {r['danger_example']['ioc_line']}")


def print_csv(results: list):
    print("\n\n# CSV")
    print("Dataset,Total lines,Batches,Danger batches,Danger %,Mean P(danger),IOC hits,Expected,Correct")
    for r in results:
        print(f"{r['name']},{r['total_lines']},{r['total_batches']},"
              f"{r['danger_batches']},{r['danger_rate']*100:.1f}%,"
              f"{r['mean_prob']:.4f},{r['ioc_hits']},{r['expected']},"
              f"{'yes' if r['correct'] else 'no'}")


def main():
    print("Loading datasets and running evaluation...")
    results = []
    for ds in DATASETS:
        print(f"  Processing: {ds['name']} ...", end=" ", flush=True)
        r = process_dataset(ds)
        results.append(r)
        print(f"{r['total_lines']:,} lines → {r['danger_batches']}/{r['total_batches']} danger batches")

    print_summary(results)
    print_detail(results)
    print_csv(results)


if __name__ == "__main__":
    main()
