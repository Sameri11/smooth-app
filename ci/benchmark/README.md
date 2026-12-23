# Stock vs Bazel benchmark

## Debug APK benchmark

The APK benchmark moved to [Sameri11/rules-flutter-apk-benchmarks](https://github.com/Sameri11/rules-flutter-apk-benchmarks). Its README covers the methodology, how to add an app, and the current baseline for each app, Smooth included.

Records from this repository's former APK workflow, up to run [50796232943](https://github.com/Sameri11/smooth-app/actions/runs/50796232943), stay on this repository's `benchmark-results` branch. They are read-only.

## Host unit-test benchmark

The host suite uses a separate frozen Smooth fixture (`0e1484478b62b527d26a83a52d6898504443dbb6`) with Flutter 3.47.3, Bazel 9.2.0, eight packages, 23 test files, and 246 cases. Coverage is off for both engines. The workflow's `rules_ref` input selects the rules revision. A rules revision that does not run the worker on the pinned SDK fails the host gate rather than timing a silent compiler fallback.

| Reported row | Fresh-runner workload |
|---|---|
| Stock Flutter clean | Restore the Flutter SDK and pub dependency cache, resolve frozen locks, then run the entire suite with `flutter test --no-pub --machine`. Never restore project `.dart_tool`, `build`, or test results. |
| Bazel unchanged | No source edit. Read the matching seed from the remote cache; all 23 test targets must hit. |
| Bazel test edit | Change one test case and its expected name, with no library edit. The edited target must execute and all 246 cases must match the declared inventory. |
| Bazel library edit | Change one application library implementation without changing its behavior or editing a test. The affected target must execute and all 246 cases must match the baseline inventory. |

Dependency preparation is measured separately. One stock setup job publishes an exact, bounded same-run dependency artifact with one-day retention. Each Bazel repetition has a cold job that seeds the remote action and test-result cache. All three readers start independently from that repetition's unchanged seed. They use read-only remote cache access, never restore a Bazel output base, and cannot share results with other repetitions or runs. Seed costs are visible but do not count as additional comparison rows.

The test gates check exact case identities and pass status, frozen pub inputs, matching Bazel module locks and cache lineage. The stock and Bazel seed workloads each run the two broken-input controls on repetition one, outside timed testing. Bazel must use the default test worker on kernel misses; an all-hit unchanged row need not start it.

The report separates test command time, time from provider job start to a validated test result, and full provider job wall time. The validated-result clock includes SDK setup and any dependency restore, but excludes negative controls. Stock restores its SDK/pub artifact; Bazel downloads its SDK on each fresh runner and reuses action and test outputs remotely. Each Bazel row compares against the same stock clean samples. At least three repeats, a validated-result median at least 10 seconds lower, and non-overlapping ranges are required for a faster verdict.

## Running and reading results

On `develop`, use **Actions → Stock vs Bazel host test benchmark → Run workflow** and set `rules_ref` (default `main`).

The summary records validity, command, validated-result and full-job medians per engine and scenario, each comparison with the stock clean rows, every host job's timings, and validity issues. The complete record is committed as `results/<run-id>-<attempt>.json` on `benchmark-results`. A partial or failed attempt is invalid; redispatch rather than mixing attempts.
