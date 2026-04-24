#!/usr/bin/env python3
#Load / Performance Test —Appendix D.4
#Measures detection pipeline latency and throughput as a function of
#batch size. GPT/LLM is intentionally excluded; all measurements reflect
#the deterministic pipeline only (IOC rules + behaviour + ML).

import argparse
import statistics
import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as APP

THRESHOLD = APP.DEFAULT_THRESHOLD  
DEFAULT_ITERATIONS = 20            

BATCH_SIZES = [10, 50, 100, 200, 500, 1000, 2000]


def make_safe_batch(n: int) -> str:
    templates = [
        '10.1.2.3 - - [{ts}] "GET /index.html HTTP/1.1" 200 3456',
        '10.1.2.4 - - [{ts}] "GET /about HTTP/1.1" 200 2345',
        '10.1.2.5 - - [{ts}] "GET /logo.png HTTP/1.1" 304 0',
        '10.1.2.6 - - [{ts}] "GET /style.css HTTP/1.1" 304 0',
        '10.1.2.3 - - [{ts}] "POST /contact HTTP/1.1" 302 0',
        '10.1.2.7 - - [{ts}] "GET /products HTTP/1.1" 200 5678',
        '10.1.2.8 - - [{ts}] "GET /blog HTTP/1.1" 200 8765',
        '10.1.2.9 - - [{ts}] "GET /services HTTP/1.1" 200 4321',
        '10.1.2.3 - - [{ts}] "GET /js/app.js HTTP/1.1" 200 12345',
        '10.1.2.4 - - [{ts}] "GET /img/hero.jpg HTTP/1.1" 200 98765',
    ]
    lines = []
    for i in range(n):
        ts = f"12/Jan/2025:10:{i // 60:02d}:{i % 60:02d} +0000"
        lines.append(templates[i % len(templates)].format(ts=ts))
    return "\n".join(lines)


def make_danger_batch(n: int) -> str:
    """Brute force attack embedded in normal traffic."""
    lines = []
    for i in range(n):
        if i % 3 == 0:
            # Inject brute-force login attempts
            lines.append(
                f'5.5.5.5 - - [12/Jan/2025:10:{i//60:02d}:{i%60:02d} +0000] '
                f'"POST /login HTTP/1.1" 401 128'
            )
        else:
            lines.append(
                f'10.0.0.{i % 256} - - [12/Jan/2025:10:{i//60:02d}:{i%60:02d} +0000] '
                f'"GET /home HTTP/1.1" 200 512'
            )
    return "\n".join(lines)


def run_pipeline(content: str) -> dict:
    """
    Full detection pipeline excluding LLM explanation.
    Mirrors process_stream_text() without rag_retrieve / explain_with_gpt calls.
    """
    lines = APP.normalize_lines(content)
    truncated = len(lines) > APP.STREAM_MAX_LINES
    if truncated:
        lines = lines[-APP.STREAM_MAX_LINES:]

    for ln in lines:
        reason = APP.ioc_force_danger(ln)
        if reason:
            return {"label": "danger", "prob": 1.0,
                    "trigger": "ioc", "truncated": truncated,
                    "lines_processed": len(lines)}

    events = APP.aggregate_behaviour(lines)
    b_risk = APP.behaviour_risk(events)

    summary = APP.build_stream_summary(lines, events)
    X_vec = APP.VECTORIZER.transform([summary])
    ml_prob = float(APP.CLF.predict_proba(X_vec)[0, 1])

    final_prob = max(b_risk, ml_prob)
    label = "danger" if final_prob >= THRESHOLD else "safe"

    max_sev = max((float(e.get("severity", 0.0)) for e in events), default=0.0)
    if max_sev >= 0.90:
        label = "danger"
        final_prob = max(final_prob, max_sev)

    return {"label": label, "prob": round(final_prob, 4),
            "trigger": "ml+behaviour", "truncated": truncated,
            "lines_processed": len(lines)}



def measure(batch: str, iterations: int) -> dict:
    """Run pipeline N times, return latency stats (ms)."""
    latencies = []

    # Warm-up (not counted)
    run_pipeline(batch)

    for _ in range(iterations):
        t0 = time.perf_counter()
        result = run_pipeline(batch)
        t1 = time.perf_counter()
        latencies.append((t1 - t0) * 1000)

    return {
        "result": result,
        "mean_ms": statistics.mean(latencies),
        "median_ms": statistics.median(latencies),
        "p95_ms": sorted(latencies)[int(0.95 * len(latencies))],
        "stdev_ms": statistics.stdev(latencies) if len(latencies) > 1 else 0.0,
        "min_ms": min(latencies),
        "max_ms": max(latencies),
    }



def print_experiment_1(results_safe: list):
    print()
    print("=" * 95)
    print("EXPERIMENT 1 — Latency vs Batch Size (safe traffic, no GPT)")
    print(f"Threshold: {THRESHOLD}  |  STREAM_MAX_LINES cap: {APP.STREAM_MAX_LINES}")
    print("=" * 95)

    hdr = f"{'Batch size':>12} {'Lines proc.':>12} {'Truncated':>10} {'Mean (ms)':>12} {'Median (ms)':>12} {'p95 (ms)':>10} {'Throughput (lines/s)':>22} {'Label':>8}"
    print(hdr)
    print("-" * len(hdr))

    for row in results_safe:
        n = row["batch_size"]
        m = row["stats"]
        lines_proc = m["result"]["lines_processed"]
        trunc = "YES" if m["result"]["truncated"] else "no"
        throughput = (lines_proc / m["mean_ms"]) * 1000
        label = m["result"]["label"]
        print(
            f"{n:>12,} {lines_proc:>12,} {trunc:>10} "
            f"{m['mean_ms']:>12.2f} {m['median_ms']:>12.2f} "
            f"{m['p95_ms']:>10.2f} {throughput:>22,.0f} {label:>8}"
        )


def print_experiment_2(results_danger: list):
    print()
    print("=" * 95)
    print("EXPERIMENT 2 — Detection Correctness Under Load (danger traffic, no GPT)")
    print("Attack type: brute-force login attempts embedded in normal traffic")
    print("=" * 95)

    hdr = f"{'Batch size':>12} {'Lines proc.':>12} {'Truncated':>10} {'Mean (ms)':>12} {'p95 (ms)':>10} {'P(danger)':>12} {'Detected':>10}"
    print(hdr)
    print("-" * len(hdr))

    for row in results_danger:
        n = row["batch_size"]
        m = row["stats"]
        lines_proc = m["result"]["lines_processed"]
        trunc = "YES" if m["result"]["truncated"] else "no"
        detected = "✓ YES" if m["result"]["label"] == "danger" else "✗ NO"
        print(
            f"{n:>12,} {lines_proc:>12,} {trunc:>10} "
            f"{m['mean_ms']:>12.2f} {m['p95_ms']:>10.2f} "
            f"{m['result']['prob']:>12.4f} {detected:>10}"
        )


def print_csv(results_safe: list, results_danger: list):
    print()
    print("# CSV — Experiment 1 (latency vs batch size)")
    print("Batch size,Lines processed,Truncated,Mean ms,Median ms,p95 ms,Throughput lines/s,Label")
    for row in results_safe:
        n = row["batch_size"]
        m = row["stats"]
        lines_proc = m["result"]["lines_processed"]
        trunc = "yes" if m["result"]["truncated"] else "no"
        tp = (lines_proc / m["mean_ms"]) * 1000
        print(f"{n},{lines_proc},{trunc},{m['mean_ms']:.2f},{m['median_ms']:.2f},{m['p95_ms']:.2f},{tp:.0f},{m['result']['label']}")

    print()
    print("# CSV — Experiment 2 (correctness under load)")
    print("Batch size,Lines processed,Truncated,Mean ms,p95 ms,P(danger),Detected")
    for row in results_danger:
        n = row["batch_size"]
        m = row["stats"]
        lines_proc = m["result"]["lines_processed"]
        trunc = "yes" if m["result"]["truncated"] else "no"
        detected = "yes" if m["result"]["label"] == "danger" else "no"
        print(f"{n},{lines_proc},{trunc},{m['mean_ms']:.2f},{m['p95_ms']:.2f},{m['result']['prob']:.4f},{detected}")



def main():
    parser = argparse.ArgumentParser(description="LogTerm Load Test")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                        help=f"Repetitions per batch size (default: {DEFAULT_ITERATIONS})")
    args = parser.parse_args()

    print(f"\nRunning load test — {args.iterations} iterations per batch size...")
    print(f"Batch sizes: {BATCH_SIZES}")
    print("GPT/LLM: excluded (deterministic pipeline only)\n")

    results_safe = []
    results_danger = []

    for n in BATCH_SIZES:
        safe_batch = make_safe_batch(n)
        danger_batch = make_danger_batch(n)

        print(f"  Batch size {n:>5} lines ...", end=" ", flush=True)
        s = measure(safe_batch, args.iterations)
        d = measure(danger_batch, args.iterations)
        results_safe.append({"batch_size": n, "stats": s})
        results_danger.append({"batch_size": n, "stats": d})
        trunc_note = " [TRUNCATED]" if s["result"]["truncated"] else ""
        print(f"safe={s['mean_ms']:.1f}ms  danger={d['mean_ms']:.1f}ms{trunc_note}")

    print_experiment_1(results_safe)
    print_experiment_2(results_danger)
    print_csv(results_safe, results_danger)


if __name__ == "__main__":
    main()
