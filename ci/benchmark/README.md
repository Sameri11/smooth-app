# Stock vs Bazel benchmark

## Debug APK benchmark

For fixed app and rules revisions, compare stock Flutter/Gradle with Bazel using four matched, same-runner pairs. Each pair runs both arms in alternating order so the verdict is based on within-job APK-time differences, not separate runners.

## Engines and commands

Each pair job runs on `ubuntu-24.04` and executes arm A and B sequentially. The stock command is:

```text
flutter build apk --debug --target-platform android-x64 --target lib/entrypoints/android/main_google_play.dart --no-pub
```

The Bazel build is `//packages/smooth_app/android/app:smooth_app` with `--nosystem_rc --nohome_rc --noworkspace_rc`, an isolated output base, `--disk_cache=`, the checked-in Maven downloader config, `--repository_cache=<empty per-job directory>`, Flutter/Android repository environment, `--android_platforms=@rules_android//:x86_64`, `--@androidsdk//:api_level=37.0`, Flutter debug mode, `-c fastbuild`, Android manifest permission merge, Java 17 toolchain/runtime, desugar, no color/curses, `--jobs=128`, experimental per-mnemonic metrics, and `--@@protobuf+//bazel/toolchains:prefer_prebuilt_protoc`. The authenticated remote-cache rc enables remote caching, not remote execution. Cold disables cache hits and uploads local results; warm/edit accepts remote hits. The build also uses `--remote_download_outputs=toplevel`, a BEP stream, a profile and `--worker_quit_after_build`, and requires `--lockfile_mode=error`.

Each pair job checks out the selected app revision and the workflow scripts at the workflow commit; the resolved rules revision is recorded. Separate preparation jobs probe each Bazel arm and stage its checked lock for the pair job. Each pair runs A and B back-to-back in alternating AB, BA, AB, BA order. Within a pair, each arm runs its cold, warm and edit/lib rows as applicable, then tears down its state before the other arm starts. Output bases, repository caches and local seeds are arm-local; no generated build state carries across arms. The checked-in module overlay and baseline lock supply the root Maven mirror installs and no-op make, m4 and pkgconfig foreign tools.
The overlay anchors are specific to the default app revision `5ede33f`. A different `app_ref` must preserve those `MODULE.bazel` anchors; its lock is probed and, if needed, regenerated once in the preparation job before the rows start.

## Scenarios and caches

- **Cold:** one clean build per arm from fresh paths with no restored local seed.
- **Warm:** clean source build using that same arm's per-pair dependency seed; project build outputs are not restored locally.
- **Edit:** Bazel changes one Dart library implementation while preserving behavior and uses that arm's own seed. Stock has no separate edit action, so its warm row is compared with Bazel's edit row.
- Every `(pair, arm)` has a distinct local seed and remote-cache salt. Cold uploads its own remote actions; that arm's warm/edit rows alone can consume them. Neither local seeds nor remote cache uploads are shared across arms or pairs.

The stock seed contains the Flutter SDK, pub cache, the Gradle user home's `~/.gradle/caches/` and `~/.gradle/wrapper/`, and the debug keystore. Those two directories are what GitHub's Gradle example for `actions/cache`, `actions/setup-java` with `cache: gradle`, and `gradle/actions/setup-gradle` with its basic provider save: downloaded dependencies, transforms, compiled build scripts and wrapper distributions. They are copied whole; other `~/.gradle/` entries such as `daemon/`, `native/` and `init.d/` (where each row installs the benchmark's Maven Central mirror script) are not seeded. Project-local Gradle state is not seeded either: the app's `build/` and `.gradle/` directories are absent, and the SDK seed excludes them for Flutter's included Gradle plugin (`packages/flutter_tools/gradle/{build,.gradle,.kotlin}`); the SDK's `.dart_tool` remains. The app leaves Gradle's local build cache at its default (off), so `caches/` holds no task outputs. The exact top-level inventory is recorded in the cold seed proof. Stock warm is therefore a fresh clean build over dependency caches. The previous baseline restored project build directories; its measurements below are historical and not directly comparable to the new stock warm baseline. The actual stock archive-plus-manifest size is recorded in the proof and report; it varies with dependency-cache contents.

The Bazel seed contains the Flutter SDK, pub cache, Bazelisk and Bazel binary only (about 1.9 GB in the previous setup). It restores no output base, disk cache or repository cache; analysis reruns and build outputs are obtained through Bazel's correctness-checked remote action cache. Each engine receives its normal CI caching rather than an artificially identical cache layout.

Under this clean-build definition stock warm and a Dart edit are the same scenario: stock CI has no incremental source-edit action cache and rebuilds the project from zero. Thus the workflow has stock cold and warm rows only. Its `edit` comparison uses stock warm rows (`stock_rows_from: warm`) against Bazel edit rows; the latter measure Bazel's incremental remote-action reuse.

The seed key and remote-cache salt include run, attempt, pair and arm. Each warm/edit reader restores only the local seed created by its own `(pair, arm)` cold row and uses only that row's salt. The remote backend is not purged.

Both engines use Google's Maven Central mirror. Bazel uses the downloader rewrite config; stock uses a Gradle init script that rewrites Central URLs in place, preserving repository order. The checked-in Bazel overlay also places the Central mirror first in the root installs' repository lists and keeps the baseline module lock; this avoids Central throttling without changing repository order outside those installs. Google and Plugin Portal remain available for their non-Central artifacts. The mirror's local cold Gradle proof took longer than the no-script proof, so that latency is not treated as representative of CI performance.

## Timing and cost

The row clock starts at the composite action's row reset and ends after the APK passes package, SDK, debug-signature and native-library validation. It includes per-row setup, seed restoration, locked pub preparation, build and validation, but not the pair job's checkout, lock staging or earlier arm rows. The report gives validated APK medians and ranges per arm; full-job wall time also includes teardown and evidence steps.

Every row records CPU model, vCPU count, RAM, runner image and runner name. `diagnostics=true` adds Bazel traces and compact execution logs as credential-scanned artifacts. Public compute has no charge. Cost is a comparison proxy: full-job minutes rounded up separately per pair job, multiplied by $0.006 per minute for a 2-core runner or $0.012 per minute for a 4-core runner.

The Bazel proof also records the critical-path total from its final build summary, profile build-phase components, and counts plus summed action-processing durations for key Android/Flutter mnemonics. Remote-cache-check events are excluded. The profile does not provide an explicit cached-versus-executed flag for these action-processing spans, so the mnemonic totals are not claimed as cache misses; local/remote location is recorded only when the trace's strategy field says so, otherwise it is unknown.

## Validity and verdict

A valid APK verdict requires exactly four completed pairs and successful proof collection, including the per-arm digest gates across all pairs and scenarios, valid lock and seed proofs, empty repository caches, and correctly salted remote-cache use. A one-pair smoke is recorded with `smoke: true` and `valid: false`. Fresh stock cold jobs use independent debug keystores, so cold APK bytes may differ: cold rows must share the expected unsigned identity while carrying distinct signers. Invalid runs have no verdicts.

For each scenario, let Δ = B−A for each pair, d̂ be the mean of four deltas, and let the half-width be `2.353 × sample_sd(Δ) / 2` (paired 90% t interval, 3 df). “B faster” or “B slower” requires the interval to exclude zero and |d̂| ≥ 10 s; otherwise the result is “no clear difference.” e1, e2 and ô (order effect) are descriptive only. Approximate minimum resolvable differences at four pairs are 43 s cold, 10 s warm and 14 s edit. Cross-engine APK hashes are reported, not required to match.

## Current baseline

[Four-pair run 50796232943](https://github.com/Sameri11/smooth-app/actions/runs/50796232943) (`results/50796232943-1.json` on `benchmark-results`), `valid: true`. A and B both use app `5ede33f204e9788c3aebe1bc77f39cfe1c3ee6ed`; B uses rules `fb511dcc1f906394cbca006179f3363aaf97629a`.

| Scenario | Stock median [range] | Bazel median [range] | d̂ ± half-width | 90% interval | Verdict |
|---|---:|---:|---:|---:|---|
| Cold | 558.5 [461.4, 609.4] s | 1084.0 [812.2, 1179.1] s | +492.9 ± 124.7 s | [+368.2, +617.6] s | B slower |
| Warm | 325.5 [222.9, 355.4] s | 253.9 [179.5, 326.4] s | −53.9 ± 59.3 s | [−113.1, +5.4] s | No clear difference |
| Edit | 325.5 [222.9, 355.4] s | 253.6 [189.7, 263.6] s | −67.2 ± 31.5 s | [−98.7, −35.7] s | B faster |

The rows ran with 4 vCPUs, image `20261129.29.1`, and CPU models AMD EPYC 7763 / 9V74 and Intel Xeon 6975P-C. Per-row runner names and environment proof are in the JSON result.

## Historical baseline (independent jobs; different method)

Run [`50683052096`](https://github.com/Sameri11/smooth-app/actions/runs/50683052096) (`results/50683052096-1.json` on `benchmark-results`): workflow commit `3331e401c`, app revision `5ede33f`, rules_flutter `fb511dc`, Flutter 3.50.0, public runners, three independent jobs per scenario, `valid: true`. This is a different method (independent jobs; confounded by runner CPU), so these values are historical and not comparable to the paired baseline above. The Dart edit row compares Bazel edit rows against stock warm rows.

| Scenario | Stock validated APK median (range) | Bazel validated APK median (range) | Full-job medians (stock / Bazel) | Bazel critical path median | Result |
|---|---|---|---|---|---|
| Cold | 540.5 s [464.5, 593.7] | 958.0 s [949.0, 964.6] | 557 / 1027 s | 648.09 s | Stock faster |
| Warm | 296.9 s [285.9, 313.9] | 274.5 s [262.3, 303.3] | 313 / 319 s | 47.94 s | No clear difference |
| Dart edit | 296.9 s [285.9, 313.9] (stock warm rows) | 287.6 s [224.8, 313.0] | 313 / 318 s | 50.88 s | No clear difference |

The Bazel APK SHA-256 is `2c3089afd51937c6c50f0f7f6a7febf68c607f0f0fc5e1f7f266870afbdc1313` for cold and warm, and `b09b605696844f8323d9aaf3a530fb1f71cf10ac7519117daca0756963029e5c` for the Dart edit. Stock used 6 jobs and 50 rounded minutes, Bazel 9 jobs and 87; the 4-core cost proxies were $0.60 and $1.044. Seeds were 4.92 GB (stock) and 1.92 GB (Bazel). Stock warm matched cold/0, and independent cold jobs had equal unsigned identity and different debug signers.

### Standalone assets comparison

[Paired four-pair run 50805848273](https://github.com/Sameri11/smooth-app/actions/runs/50805848273): A is tar at app `5ede33f204e9788c3aebe1bc77f39cfe1c3ee6ed`; B is standalone at app `5e35dbff03ad34402ea538653f4a3b34358499f5`; both use rules `fb511dcc1f906394cbca006179f3363aaf97629a`.

| Scenario | d̂ ± half-width | 90% interval | Verdict |
|---|---:|---:|---|
| Cold | −21.5 ± 22.0 s | [−43.5, +0.4] s | No clear difference |
| Warm | −9.0 ± 11.6 s | [−20.6, +2.6] s | No clear difference |
| Dart edit | −3.8 ± 3.4 s | [−7.2, −0.3] s | No clear difference |

The earlier unpaired comparison was confounded by runner CPU; in particular its edit gap (285 vs 212 s) is not evidence of an asset-layout effect.



## Historical baseline (previous app)

The following run used a different app revision and Flutter version and is not directly comparable to the current baseline.

Run `45988469123` (`results/45988469123-1.json` on `benchmark-results`): workflow commit `d9e80fb`, app revision `4c5f148`, rules_flutter `55c8a63`, Flutter 3.47.3, 4 vCPU / 16 GiB public runners, three repeats, `valid: true`. The Dart edit row compares Bazel edit rows against stock warm rows.

| Scenario | Stock validated APK median (range) | Bazel validated APK median (range) | Full-job medians (stock / Bazel) | Bazel critical path median | Result |
|---|---|---|---|---|---|
| Cold | 480.3 s [460.1, 595.5] | 805.2 s [785.2, 870.4] | 597 / 857 s | 534.77 s | Stock faster |
| Warm | 385.0 s [343.6, 415.9] | 271.0 s [257.3, 297.7] | 408 / 290 s | 66.91 s | Bazel faster |
| Dart edit | 385.0 s (stock warm rows) | 324.0 s [321.6, 384.3] | 408 / 352 s | 129.09 s | No clear difference |

The Bazel APK SHA-256 is `d7c3295e543c91bd16c99325181debd5517f51231d1f28cd16fd6a25ea694d12` for cold and warm, and `7c74e34582fa17a9cf37d9c5d6902b2597ddc07e0dd5be4dad5399c62888640d` for the Dart edit. The harness now derives Flutter from the app's `.fvmrc`, reports changed-path diagnostics when tracked source changes during a build, and validates stock APK native libraries against their declared ABI inventory.

Stock used 6 jobs and 51 rounded minutes, Bazel 9 jobs and 80; the 4-core cost proxies were $0.612 and $0.96. Seeds were 5.13 GB (stock) and 1.92 GB (Bazel). Stock warm matched cold/0, and independent cold jobs had equal unsigned identity and different debug signers.

## Historical baseline (earlier methodology)

First recorded results: run `44709431697`, app revision `6e7408f`, 4 vCPU / 16 GiB public runners, three repeats per engine/scenario. This is a historical baseline under the previous definition: stock warm and Dart-edit seeds restored project build directories. Those stock timings are not directly comparable to the clean-build stock warm/edit comparison now used; the new stock warm measurements form a new baseline.

| Scenario | Stock validated APK median (rows) | Bazel validated APK median (rows) | Full-job medians (stock / Bazel) | Historical result |
|---|---|---|---|---|
| Cold | 490.8 s (487.0, 498.1, 490.8) | 1073.5 s (820.1, 1125.0, 1073.5) | 511 / 1135 s | Stock faster |
| Warm | 275.9 s (275.9, 230.3, 279.3) | 246.3 s (225.4, 246.3, 277.3) | 287 / 271 s | No clear difference |
| Dart edit | 280.6 s (280.6, 286.7, 245.3) | 321.7 s (323.1, 293.1, 321.7) | 292 / 340 s | Stock faster |

Those 9 stock jobs used 59 rounded minutes and 9 Bazel jobs used 87; the 4-core cost proxies were $0.708 and $1.044. Bazel cold/warm hashes matched across rows; edit hashes matched one another and differed from cold. Stock warm matched cold/0, and independent cold jobs had equal unsigned identity and different debug signers.

## Limits

The sample is small (four matched pairs). The remote-cache backend is shared, despite per-pair/per-arm salts; network and hosted-runner variance remain. The local Gradle mirror proof showed higher elapsed time than its uncontrolled no-mirror comparison; it verifies repository routing and correctness, not representative mirror latency. Warm cache sizes and contents differ by design between engines. The app, Flutter/Android toolchain and resolved rules revisions are recorded so results remain scoped to their exact inputs.

## Host unit-test benchmark

The host suite uses a separate frozen Smooth fixture (`0e1484478b62b527d26a83a52d6898504443dbb6`) with Flutter 3.47.3, Bazel 9.2.0, eight packages, 23 test files, and 246 cases. Coverage is off for both engines. APK `a_app_ref` and arm rule refs select the APK inputs; the host suite uses `b_rules_ref`. A rules revision that does not run the worker on the pinned SDK fails the host gate rather than timing a silent compiler fallback.

| Reported row | Fresh-runner workload |
|---|---|
| Stock Flutter clean | Restore the Flutter SDK and pub dependency cache, resolve frozen locks, then run the entire suite with `flutter test --no-pub --machine`. Never restore project `.dart_tool`, `build`, or test results. |
| Bazel unchanged | No source edit. Read the matching seed from the remote cache; all 23 test targets must hit. |
| Bazel test edit | Change one test case and its expected name, with no library edit. The edited target must execute and all 246 cases must match the declared inventory. |
| Bazel library edit | Change one application library implementation without changing its behavior or editing a test. The affected target must execute and all 246 cases must match the baseline inventory. |

Dependency preparation is measured separately. One stock setup job publishes an exact, bounded same-run dependency artifact with one-day retention. Each Bazel repetition has a cold job that seeds the remote action and test-result cache. All three readers start independently from that repetition's unchanged seed. They use read-only remote cache access, never restore a Bazel output base, and cannot share results with other repetitions, runs, or the APK suite. Seed costs are visible but do not count as additional comparison rows.

The test gates check exact case identities and pass status, frozen pub inputs, matching Bazel module locks and cache lineage. The stock and Bazel seed workloads each run the two broken-input controls on repetition one, outside timed testing. Bazel must use the default test worker on kernel misses; an all-hit unchanged row need not start it.

The report separates test command time, time from provider job start to a validated test result, and full provider job wall time. The validated-result clock includes SDK setup and any dependency restore, but excludes negative controls. Stock restores its SDK/pub artifact; Bazel downloads its SDK on each fresh runner and reuses action and test outputs remotely. Each Bazel row compares against the same stock clean samples. As for APKs, at least three repeats, a validated-result median at least 10 seconds lower, and non-overlapping ranges are required for a faster verdict.

## Running and reading results

On `develop`, use **Actions → Stock vs Bazel benchmark → Run workflow**. Choose `suite` (`apk`, `test`, or `both`), then for APK set `a_engine`, `a_app_ref`, `a_rules_ref`, `b_engine`, `b_app_ref`, and `b_rules_ref`. `pairs` is 1 for a non-valid smoke or 4 for a verdict; `diagnostics` optionally uploads credential-scanned traces and compact logs. The default APK comparison is stock versus Bazel at the same app revision. For a rules speed claim, set A to Bazel at `main` and B to Bazel at the candidate rules revision, keeping the app revision the same.

The summary records validity, per-arm APK medians and ranges, per-pair deltas, verdict intervals, row timings, runner proof and seed costs. The complete record is committed as `results/<run-id>-<attempt>.json` on `benchmark-results`. A partial or failed attempt is invalid; redispatch rather than mixing attempts.
