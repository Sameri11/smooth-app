#!/usr/bin/env python3
"""Collect, validate, summarize, retire seed caches, and persist one run.

`report.py show <record.json>` renders the summary of a stored record of either schema.
"""
import base64
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from datetime import datetime

REPO = os.environ.get("GITHUB_REPOSITORY", "")
RUN = os.environ.get("GITHUB_RUN_ID", "")
ATTEMPT = int(os.environ.get("GITHUB_RUN_ATTEMPT", "0"))
WORKFLOW_SHA = os.environ.get("GITHUB_SHA", "")
TOKEN = os.environ.get("GH_TOKEN", "")
APK_TARGET = "//packages/smooth_app/android/app:smooth_app"
ROW_SCENARIOS = {"stock": ("cold", "warm"), "bazel": ("cold", "warm", "lib")}
# Stock CI has no incremental edit build, so its clean warm row stands in for the edit scenario.
COMPARED_ROW = {"stock": {"cold": "cold", "warm": "warm", "edit": "warm"},
                "bazel": {"cold": "cold", "warm": "warm", "edit": "lib"}}
SEED_CAPS = {"stock": 8 * 1024**3, "bazel": 3 * 1024**3}
VERDICT_PAIRS = 4
THRESHOLD_SECONDS = 10


def gh(*args, check=True):
    result = subprocess.run(["gh", *args], text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env={**os.environ, "GH_TOKEN": TOKEN})
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or "gh command failed")
    return result


def proofs_from_log(log):
    """Decodes every row proof a pair job printed, keyed by row id."""
    proofs = {}
    for match in re.finditer(r"APK_TIMING_META (\S+) (\{[^\r\n]+\})", log):
        row_id = match[1]
        if row_id in proofs:
            raise ValueError(f"repeated timing proof for {row_id}")
        meta = json.loads(match[2])
        if meta.get("encoding") != "gzip+base64" or not 1 <= meta.get("chunks", 0) <= 2048:
            raise ValueError(f"invalid proof metadata for {row_id}")
        chunks = {}
        pattern = r"APK_TIMING_CHUNK " + re.escape(row_id) + r" (\d+)/(\d+) ([A-Za-z0-9+/=]+)"
        for chunk in re.finditer(pattern, log):
            index, count = int(chunk[1]), int(chunk[2])
            if count != meta["chunks"] or not 1 <= index <= count or index in chunks:
                raise ValueError(f"invalid proof chunk for {row_id}")
            chunks[index] = chunk[3]
        if len(chunks) != meta["chunks"]:
            raise ValueError(f"incomplete proof chunks for {row_id}")
        raw = gzip.decompress(base64.b64decode("".join(chunks[i] for i in range(1, len(chunks) + 1))))
        if hashlib.sha256(raw).hexdigest() != meta.get("sha256"):
            raise ValueError(f"proof digest mismatch for {row_id}")
        proofs[row_id] = json.loads(raw)
    return proofs


def median(values):
    values = sorted(values)
    return (values[(len(values) - 1) // 2] + values[len(values) // 2]) / 2


def finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def persist_result(output, subject):
    """Write one benchmark record to the existing results branch."""
    branch = "benchmark-results"
    with tempfile.TemporaryDirectory(prefix="benchmark-results-") as directory:
        path = Path(directory)
        subprocess.run(["git", "init", "-q", "-b", branch], cwd=path, check=True)
        subprocess.run(["git", "config", "user.name", "github-actions[bot]"], cwd=path, check=True)
        subprocess.run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], cwd=path, check=True)
        remote = gh("api", f"repos/{REPO}/git/ref/heads/{branch}", check=False)
        if remote.returncode == 0:
            subprocess.run(["git", "remote", "add", "origin", f"https://github.com/{REPO}.git"], cwd=path, check=True)
            subprocess.run(["git", "fetch", "--depth=1", "origin", branch], cwd=path, check=True)
            subprocess.run(["git", "checkout", "-B", branch, "FETCH_HEAD"], cwd=path, check=True)
        target = path / "results" / f"{RUN}-{ATTEMPT}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(output)
        subprocess.run(["git", "add", str(target.relative_to(path))], cwd=path, check=True)
        subprocess.run(["git", "commit", "-m", f"{subject} {RUN}-{ATTEMPT}"], cwd=path, check=True)
        push_env = {**os.environ, "GIT_ASKPASS": "echo", "GIT_TERMINAL_PROMPT": "0"}
        subprocess.run(["git", "-c", f"http.https://github.com/.extraheader=AUTHORIZATION: basic {base64.b64encode(('x-access-token:'+TOKEN).encode()).decode()}",
                        "push", "https://github.com/" + REPO + ".git", branch], cwd=path, env=push_env, check=True)


def pair_job_name(pair):
    return f"APK pair {pair['pair']} / {pair['order']}"


def seed_key(pair, arm, engine):
    return f"apk-pair-{RUN}-{ATTEMPT}-{WORKFLOW_SHA}-{pair}-{arm}-{engine}-cold"


def epoch_seconds(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def check_argv(engine, argv):
    if engine == "stock":
        expected = ["build", "apk", "--debug", "--target-platform", "android-x64",
                    "--target", "lib/entrypoints/android/main_google_play.dart", "--no-pub"]
        if (not argv or not argv[0].endswith("/flutter")
                or len(argv) != len(expected) + 1 or argv[1:] != expected):
            raise ValueError("stock timed build argv differs from the benchmark command")
        return
    required = ("build", "--disk_cache=", "--lockfile_mode=error", "--jobs=128",
                "--remote_download_outputs=toplevel", "--android_platforms=@rules_android//:x86_64",
                "--@androidsdk//:api_level=37.0",
                "-c", "fastbuild", "--merge_android_manifest_permissions",
                "--experimental_record_metrics_for_all_mnemonics",
                "--@@protobuf+//bazel/toolchains:prefer_prebuilt_protoc", APK_TARGET)
    path_flags = ("--output_base=", "--repository_cache=", "--downloader_config=",
                  "--bazelrc=", "--build_event_json_file=")
    if (not argv or not argv[0].endswith("/bazel")
            or any(value not in argv for value in required)
            or not all(any(arg.startswith(prefix) for arg in argv) for prefix in path_flags)
            or not any(arg.endswith("/ci/benchmark/maven-downloader.cfg") for arg in argv)):
        raise ValueError("Bazel timed build argv is missing required benchmark flags")


def check_row(row, proof, spec):
    pair, arm, scenario, engine = row["pair"], row["arm"], row["scenario"], spec["engine"]
    if (proof.get("head"), str(proof.get("run_id")), str(proof.get("attempt"))) != (
            WORKFLOW_SHA, RUN, str(ATTEMPT)):
        raise ValueError("proof run/workflow identity mismatch")
    body = proof["body"]
    ident = body.get("identity", {})
    if (ident.get("head"), str(ident.get("run_id")), str(ident.get("attempt")), ident.get("engine"),
            ident.get("scenario"), ident.get("pair"), ident.get("arm")) != (
            WORKFLOW_SHA, RUN, str(ATTEMPT), engine, scenario, pair, arm):
        raise ValueError("proof row identity mismatch")
    if ident.get("app_commit") != spec["app_sha"]:
        raise ValueError("row app commit differs from the arm")
    if engine == "bazel" and ident.get("rules_revision") != spec["rules_sha"]:
        raise ValueError("row rules commit differs from the arm")
    if body.get("workflow_job_status") != "success":
        raise ValueError("row steps did not attest success")
    timed_name = "stock-flutter-build-apk" if engine == "stock" else "bazel-build-apk"
    timed = [command for command in body.get("commands", []) if command.get("name") == timed_name]
    if len(timed) != 1 or not isinstance(timed[0].get("argv"), list):
        raise ValueError("timed build command and argv missing from proof")
    argv = timed[0]["argv"]
    check_argv(engine, argv)
    clock = body.get("workflow_clock") or {}
    start, end = clock.get("job_start_epoch"), clock.get("row_end_epoch")
    row.update(engine=engine, validated_apk_seconds=body.get("required_result_duration_seconds"),
               row_seconds=round(end - start, 3) if finite(start) and finite(end) else None,
               row_start_epoch=start,
               repository_cache_before=body.get("repository_cache_before"),
               remote_cache=body.get("remote_cache"), workflow_clock=clock,
               cache=body.get("cache_metrics"), artifact=body.get("artifact"),
               timed_build_argv=argv, lock_diff=body.get("lock_diff"),
               rules_commit=ident.get("rules_revision") or None, app_commit=ident.get("app_commit"),
               runner=body.get("runner"), bazel_profile=body.get("bazel_profile"),
               bazel_critical_path=body.get("bazel_critical_path"),
               diagnostics=body.get("diagnostics"))
    if not finite(row["validated_apk_seconds"]) or not finite(row["row_seconds"]):
        raise ValueError("missing timed APK/row duration")
    key = seed_key(pair, arm, engine)
    if engine == "bazel":
        lock = row["lock_diff"] or {}
        if (not isinstance(lock.get("regenerated"), bool)
                or not isinstance(lock.get("diff_stat"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", lock.get("lock_sha256", ""))):
            raise ValueError("Bazel module lock refresh proof missing")
        inventory = row["repository_cache_before"] or {}
        if not inventory or any(v.get("bytes") != 0 or v.get("files") != 0 for v in inventory.values()):
            raise ValueError("Bazel repository cache is not empty")
        if (row["remote_cache"] or {}).get("salt", "") != f"{RUN}/{ATTEMPT}/{pair}/{arm}":
            raise ValueError("remote cache salt mismatch")
    operations = (row["cache"] or {}).get("operations", [])
    if scenario == "cold":
        pack = next((o for o in operations if o.get("command") == "pack"), {})
        cap = SEED_CAPS[engine]
        if pack.get("status") != "ok" or pack.get("key") != key or pack.get("combined_bytes", cap + 1) > cap:
            raise ValueError("local seed pack/key/cap proof failed")
    else:
        restore = next((o for o in operations if o.get("command") == "restore"), {})
        if not (clock.get("cache_hit") is True and clock.get("cache_expected_key") == key and
                clock.get("cache_matched_key") == key and restore.get("status") == "ok" and
                restore.get("key") == key):
            raise ValueError("exact seed restore proof failed")
        if not any(o.get("command") == "pack" and o.get("status") == "skipped" for o in operations):
            raise ValueError("reader published a seed")


def digest_gates(arms, pairs, table):
    errors = []
    if not pairs:
        return ["no pair definitions available"]
    for arm, spec in arms.items():
        artifact = lambda pair, scenario: (table.get((pair, arm, scenario), {}).get("artifact") or {})
        indices = [p["pair"] for p in pairs]
        def has_row(pair, scenario):
            row = table.get((pair, arm, scenario))
            return row is not None and finite(row.get("validated_apk_seconds")) and bool(row.get("artifact"))
        present = [p for p in indices if all(has_row(p, s) for s in
                                              (("cold", "warm", "lib") if spec["engine"] == "bazel"
                                               else ("cold", "warm")))]
        if spec["engine"] == "bazel":
            plain = [artifact(p, s).get("sha256") for p in present for s in ("cold", "warm")]
            edits = [artifact(p, "lib").get("sha256") for p in present]
            if plain and (not plain[0] or any(x != plain[0] for x in plain)):
                errors.append(f"arm {arm}: Bazel APK digests differ across cold/warm rows")
            if edits and (not edits[0] or any(x != edits[0] for x in edits) or
                          (plain and edits[0] == plain[0])):
                errors.append(f"arm {arm}: Bazel Dart-edit APK digest gate failed")
            continue
        present = [p for p in indices if table.get((p, arm, "cold")) and table.get((p, arm, "warm"))]
        for p in present:
            if not artifact(p, "cold").get("sha256") or artifact(p, "warm").get("sha256") != artifact(p, "cold").get("sha256"):
                errors.append(f"arm {arm}: stock warm APK differs from its cold row in pair {p}")
        if not present:
            continue
        first = artifact(present[0], "cold")
        identity = (first.get("kernel_sha256"), first.get("bytes"), first.get("member_count"),
                    first.get("native_inventory"))
        signer = first.get("signing", {}).get("digests")
        for p in present[1:]:
            other = artifact(p, "cold")
            if ((other.get("kernel_sha256"), other.get("bytes"), other.get("member_count"),
                 other.get("native_inventory")) != identity
                    or other.get("signing", {}).get("digests") == signer):
                errors.append(f"arm {arm}: stock cold in pair {p} is not signature-only variation")
    return errors


def verdict(differences):
    if len(differences) != VERDICT_PAIRS:
        return None
    mean = sum(differences) / VERDICT_PAIRS
    sample_sd = math.sqrt(sum((delta - mean) ** 2 for delta in differences) / (VERDICT_PAIRS - 1))
    half_width = 2.353 * sample_sd / 2
    lower, upper = mean - half_width, mean + half_width
    e1 = (differences[0] + differences[1]) / 2
    e2 = (differences[2] + differences[3]) / 2
    order_effect = (sum(differences[1::2]) / 2 - sum(differences[::2]) / 2) / 2
    excludes_zero = lower > 0 or upper < 0
    if excludes_zero and abs(mean) >= THRESHOLD_SECONDS:
        label = "B faster" if mean < 0 else "B slower"
    else:
        label = "no clear difference"
    return {"label": label, "e1_seconds": e1, "e2_seconds": e2,
            "balanced_b_minus_a_seconds": mean, "half_width_seconds": half_width,
            "interval_seconds": [lower, upper], "order_effect_seconds": order_effect}


def arm_stats(values):
    return {"median": median(values), "min": min(values), "max": max(values)} if values else None


def comparisons_for(arms, pairs, table, valid):
    comparisons = []
    for scenario in ("cold", "warm", "edit"):
        rows_from = {arm: COMPARED_ROW[spec["engine"]][scenario] for arm, spec in arms.items()}
        group = {arm: [table.get((p["pair"], arm, rows_from[arm]), {}) for p in pairs] for arm in arms}
        complete = all(finite(row.get("validated_apk_seconds")) for rows in group.values() for row in rows)
        seconds = {arm: [row.get("validated_apk_seconds") for row in rows] for arm, rows in group.items()}
        differences = ([round(b - a, 3) for a, b in zip(seconds["a"], seconds["b"])]
                       if complete else [])
        critical = {}
        for arm, rows in group.items():
            values = [(row.get("bazel_critical_path") or {}).get("seconds") for row in rows]
            values = [v for v in values if finite(v)]
            critical[arm] = median(values) if values else None
        row_wall = {arm: arm_stats([r["row_seconds"] for r in rows if finite(r.get("row_seconds"))])
                    for arm, rows in group.items()}
        comparisons.append({
            "scenario": scenario, "rows_from": rows_from, "n_pairs": len(pairs) if complete else 0,
            "orders": [p["order"] for p in pairs],
            "validated_apk_seconds": seconds,
            "validated_apk_stats": {arm: arm_stats(values) if complete else None
                                    for arm, values in seconds.items()},
            "row_seconds_stats": row_wall,
            "b_minus_a_seconds": differences,
            "median_b_minus_a_seconds": median(differences) if differences else None,
            "order_balanced_verdict": verdict(differences) if valid and complete else None,
            "bazel_critical_path_median_seconds": critical,
            "verdict": (verdict(differences)["label"] if valid and complete and len(differences) == VERDICT_PAIRS
                        else "invalid")})
    return comparisons


def collect_apk(arms, pairs):
    errors, rows, pair_jobs = [], [], []
    try:
        jobs_doc = json.loads(gh(
            "api", f"repos/{REPO}/actions/runs/{RUN}/attempts/{ATTEMPT}/jobs?per_page=100").stdout)
        by_name = {}
        for job in jobs_doc.get("jobs", []):
            by_name.setdefault(job["name"], []).append(job)
    except Exception as exc:
        errors.append(f"could not list workflow jobs: {exc}")
        by_name = {}
    for pair in pairs:
        name = pair_job_name(pair)
        order = (pair["first"], pair["second"])
        expected = [(arm, scenario) for arm in order for scenario in ROW_SCENARIOS[arms[arm]["engine"]]]
        matches = by_name.get(name, [])
        record = {"name": name, "pair": pair["pair"], "order": pair["order"],
                  "job_ids": [j["id"] for j in matches]}
        pair_jobs.append(record)
        proofs = {}
        if len(matches) != 1:
            errors.append(f"{name}: missing or duplicate job")
        else:
            job = matches[0]
            record.update(job_id=job["id"], conclusion=job.get("conclusion"))
            try:
                record["provider_seconds"] = epoch_seconds(job["completed_at"]) - epoch_seconds(job["started_at"])
                if job.get("status") != "completed" or job.get("conclusion") != "success":
                    raise ValueError("job did not succeed")
                proofs = proofs_from_log(gh("api", "--allow-escape-sequences",
                                            f"repos/{REPO}/actions/jobs/{job['id']}/logs").stdout)
                if job.get("runner_name"):
                    for proof in proofs.values():
                        proof.setdefault("body", {}).setdefault("runner", {})["runner_name"] = job["runner_name"]
            except Exception as exc:
                errors.append(f"{name} ({job['id']}): {exc}")
        pair_rows = []
        for arm, scenario in expected:
            row_id = f"{pair['pair']}-{arm}-{scenario}"
            row = {"name": f"{name} / {arm} / {scenario}", "row_id": row_id, "pair": pair["pair"],
                   "order": pair["order"], "arm": arm, "scenario": scenario}
            try:
                if row_id not in proofs:
                    raise ValueError("row proof missing")
                check_row(row, proofs[row_id], arms[arm])
            except Exception as exc:
                row["evidence_error"] = str(exc)
                errors.append(f"{row['name']}: {exc}")
            rows.append(row)
            pair_rows.append(row)
        starts = {arm: [r.get("row_start_epoch") for r in pair_rows if r["arm"] == arm] for arm in order}
        if (all(finite(x) for values in starts.values() for x in values)
                and max(starts[order[0]]) >= min(starts[order[1]])):
            errors.append(f"{name}: arm blocks did not run in order {pair['order']}")
        if all(r.get("runner") for r in pair_rows):
            runners = {(r["runner"] or {}).get("runner_name") for r in pair_rows}
            if len(runners) != 1 or None in runners:
                errors.append(f"{name}: rows did not record one runner")
    return errors, rows, pair_jobs


def apk_result():
    arms = json.loads(os.environ["APK_ARMS"])
    pairs = json.loads(os.environ["APK_PAIRS"])
    errors, rows, pair_jobs = collect_apk(arms, pairs)
    table = {(r["pair"], r["arm"], r["scenario"]): r for r in rows}
    errors += digest_gates(arms, pairs, table)
    for arm, spec in arms.items():
        locks = {(r["lock_diff"] or {}).get("lock_sha256") for r in rows
                 if r["arm"] == arm and r.get("lock_diff")}
        if spec["engine"] == "bazel" and len(locks) > 1:
            errors.append(f"arm {arm}: lock refresh proof differs across rows")
    comparisons = comparisons_for(arms, pairs, table, not errors) if pairs else []
    smoke = len(pairs) < VERDICT_PAIRS
    if smoke:
        errors.append(f"smoke run: {len(pairs)} pair(s), verdicts need {VERDICT_PAIRS}")
    valid = not errors
    minutes = sum(math.ceil(j["provider_seconds"] / 60) for j in pair_jobs if finite(j.get("provider_seconds")))
    seeds = [{"pair": r["pair"], "arm": r["arm"], "engine": r.get("engine"),
              "combined_bytes": next((o.get("combined_bytes") for o in (r.get("cache") or {}).get("operations", [])
                                      if o.get("command") == "pack" and o.get("status") == "ok"), None)}
             for r in rows if r["scenario"] == "cold"]
    runners = [{"row": r["row_id"], "cpu_model": (r.get("runner") or {}).get("cpu_model"),
                "vcpus": (r.get("runner") or {}).get("cpu_count"),
                "memory_bytes": (r.get("runner") or {}).get("memory_bytes"),
                "image_version": (r.get("runner") or {}).get("run_image_version"),
                "runner_name": (r.get("runner") or {}).get("runner_name")} for r in rows]
    return {"schema_version": 2, "mode": "paired", "run_id": RUN, "run_attempt": ATTEMPT,
            "workflow_commit": WORKFLOW_SHA, "arms": arms, "pairs": pairs, "n_pairs": len(pairs),
            "smoke": smoke, "valid": valid, "issues": errors,
            "diagnostics": os.environ.get("APK_DIAGNOSTICS") == "true",
            "verdict_rule": {"pairs": VERDICT_PAIRS, "threshold_seconds": THRESHOLD_SECONDS,
                             "interval": "paired 90% t interval: mean +/- 2.353*sample_sd/2",
                             "order_effect": "(mean_BA_delta-mean_AB_delta)/2"},
            "runner_class": "ubuntu-24.04 standard public runner", "runners": runners,
            "seed_cache_proofs": seeds, "comparisons": comparisons, "pair_jobs": pair_jobs,
            "cost": {"jobs": len(pair_jobs), "rounded_job_minutes": minutes, "public_compute_usd": 0,
                     "2_core_proxy_usd": round(minutes * .006, 3), "4_core_proxy_usd": round(minutes * .012, 3)},
            "rows": rows}


def short(sha):
    return sha[:9] if sha else "—"


def stats_text(stats):
    return f"{stats['median']:.1f} s [{stats['min']:.1f}, {stats['max']:.1f}]" if stats else "—"


def v2_summary(result):
    lines = ["# Paired debug APK benchmark", "", f"Valid: **{str(result['valid']).lower()}**"
             + (" (smoke run)" if result.get("smoke") else ""),
             f"Workflow commit: `{result['workflow_commit']}`  ",
             f"Pairs: {result['n_pairs']} ({', '.join(p['order'] for p in result['pairs'])})", "",
             "| Arm | Engine | App commit | Rules commit |", "|---|---|---|---|"]
    for arm, spec in result["arms"].items():
        lines.append(f"| {arm.upper()} | {spec['engine']} | `{short(spec.get('app_sha'))}` | "
                     f"`{short(spec.get('rules_sha')) if spec['engine'] == 'bazel' else '—'}` |")
    lines += ["",              "| Scenario | A median [range] | B median [range] | B−A per pair (s) | e1 (s) | e2 (s) | d̂ ± half-width (s) | 90% interval (s) | ô (s) | Verdict |",
             "|---|---:|---:|---|---:|---:|---:|---:|---:|---|"]
    for c in result["comparisons"]:
        stats = c["validated_apk_stats"]
        rows_from = c["rows_from"]
        label = c["scenario"] + ("" if rows_from["a"] == rows_from["b"] else
                                 f" (A rows: {rows_from['a']}, B rows: {rows_from['b']})")
        balanced = c.get("order_balanced_verdict") or {}
        interval = balanced.get("interval_seconds")
        interval_text = (f"[{interval[0]:+.1f}, {interval[1]:+.1f}]" if interval else "—")
        estimate_text = (f"{balanced['balanced_b_minus_a_seconds']:+.1f} ± "
                         f"{balanced['half_width_seconds']:.1f}" if interval else "—")
        lines.append(f"| {label} | {stats_text(stats.get('a'))} | {stats_text(stats.get('b'))} | "
                     f"{', '.join(f'{d:+.1f}' for d in c['b_minus_a_seconds']) or '—'} | "
                     f"{balanced.get('e1_seconds', '—')} | {balanced.get('e2_seconds', '—')} | "
                     f"{estimate_text} | {interval_text} | "
                     f"{balanced.get('order_effect_seconds', '—')} | {c['verdict']} |")
    lines += ["", "Bazel critical-path medians (s): " + "; ".join(
        f"{c['scenario']} A {c['bazel_critical_path_median_seconds'].get('a') or '—'} / "
        f"B {c['bazel_critical_path_median_seconds'].get('b') or '—'}" for c in result["comparisons"])]
    lines += ["", "## Every row", "",
              "| Pair | Arm | Row | APK (s) | Row (s) | CPU | vCPU | RAM (GiB) | Image | Runner | APK SHA-256 |",
              "|---|---|---|---:|---:|---|---:|---:|---|---|---|"]
    for row in result["rows"]:
        runner = row.get("runner") or {}
        ram = runner.get("memory_bytes")
        lines.append(f"| {row['pair']} ({row['order']}) | {row['arm'].upper()} | {row['scenario']} | "
                     f"{row.get('validated_apk_seconds', '—')} | {row.get('row_seconds', '—')} | "
                     f"{runner.get('cpu_model', '—')} | {runner.get('cpu_count', '—')} | "
                     f"{round(ram / 2**30, 1) if finite(ram) else '—'} | {runner.get('run_image_version', '—')} | "
                     f"{runner.get('runner_name', '—')} | `{(row.get('artifact') or {}).get('sha256', '—')}` |")
    lines += ["", "## Seeds", ""] + [
        f"- pair {s['pair']} arm {s['arm'].upper()} ({s['engine']}): {s['combined_bytes'] or 'missing'} bytes"
        for s in result["seed_cache_proofs"]]
    cost = result["cost"]
    lines += ["", f"Cost proxy: {cost['jobs']} pair jobs, {cost['rounded_job_minutes']} rounded minutes, "
                  f"${cost['4_core_proxy_usd']:.3f} at the 4-core rate."]
    if result["issues"]:
        lines += ["", "## Validity issues", ""] + [f"- {issue}" for issue in result["issues"]]
    return lines


def v1_summary(result):
    comparisons, rows = result.get("comparisons", []), result.get("rows", [])
    lines = ["# Stock vs Bazel debug APK benchmark", "", f"Valid: **{str(result.get('valid')).lower()}**",
             f"Workflow commit: `{result.get('workflow_commit')}`  ", f"Rules commit: `{result.get('rules_commit')}`  ",
             f"App commit: `{result.get('app_commit') or result.get('app_ref')}`", "", "## Seed sizes", ""]
    for seed in result.get("seed_cache_proofs", []):
        lines.append(f"- {seed['engine']}: {seed['combined_bytes'] if seed['combined_bytes'] is not None else 'missing'} bytes")
    lines += ["", "| Scenario | Stock median (s) | Bazel median (s) | Stock full-job median (s) | Bazel full-job median (s) | Verdict |",
              "|---|---:|---:|---:|---:|---|"]
    for c in comparisons:
        a, b = c["validated_apk_median_seconds"], c["full_job_median_seconds"]
        lines.append(f"| {c['scenario']} (stock rows: {c['stock_rows_from']}) | {a.get('stock', '—')} | {a.get('bazel', '—')} | {b.get('stock', '—')} | {b.get('bazel', '—')} | {c['verdict']} |")
    lines += ["", "## Every row", "", "| Job | APK seconds | Full-job seconds | vCPU | RAM (GiB) | APK SHA-256 |",
              "|---|---:|---:|---:|---:|---|"]
    for row in rows:
        runner = row.get("runner") or {}
        ram = runner.get("memory_bytes")
        lines.append(f"| {row['name']} | {row.get('validated_apk_seconds', '—')} | {row.get('provider_seconds', '—')} | {runner.get('cpu_count', '—')} | {round(ram / 2**30, 1) if finite(ram) else '—'} | `{(row.get('artifact') or {}).get('sha256', '—')}` |")
    if result.get("issues"):
        lines += ["", "## Validity issues", ""] + [f"- {issue}" for issue in result["issues"]]
    return lines


def summary_lines(result):
    return v2_summary(result) if result.get("schema_version") == 2 else v1_summary(result)


def main():
    suite = os.environ.get("BENCHMARK_SUITE", "apk")
    if suite not in ("apk", "test", "both"):
        raise ValueError("BENCHMARK_SUITE must be apk, test, or both")
    if suite == "test":
        from host_report import main as host_main
        return host_main()
    host_result = host_summary_lines = None
    if suite == "both":
        from host_report import collect as collect_host, summary_lines as host_summary_lines
        try:
            host_result = collect_host()
        except Exception as exc:
            host_result = {"valid": False, "issues": [f"host report collection failed: {exc}"]}
            host_summary_lines = None
    result = apk_result()
    apk_valid = result["valid"]
    summary = summary_lines(result)
    if suite == "both":
        result.update(suite=suite, apk_valid=apk_valid, host_tests=host_result,
                      valid=apk_valid and host_result["valid"])
        if host_summary_lines is None:
            summary += ["", "# Host unit-test benchmark", "", "Valid: **false**", "", "## Validity issues", "",
                        *[f"- {issue}" for issue in host_result.get("issues", ["host summary unavailable"])]]
        else:
            summary += [""] + host_summary_lines(host_result)
    output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    (Path(tempfile.gettempdir()) / "benchmark.json").write_text(output)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
        stream.write("\n".join(summary) + "\n")
    persist_result(output, "Record APK benchmark")
    return 0 if result["valid"] or result.get("smoke") else 1


if __name__ == "__main__":
    try:
        if sys.argv[1:2] == ["show"]:
            print("\n".join(summary_lines(json.loads(Path(sys.argv[2]).read_text()))))
            raise SystemExit(0)
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"report failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise
