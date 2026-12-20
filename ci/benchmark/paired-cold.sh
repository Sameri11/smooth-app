#!/usr/bin/env bash
set -uo pipefail

base="$RUNNER_TEMP/attribution"
results="$base/results"
mkdir -p "$results"
export APK_BAZEL_JOBS=128 APK_REPEAT=0 ATTRIBUTION_LOCAL_ONLY=1
export CI=true FLUTTER_SUPPRESS_ANALYTICS=true
if [[ "$EXPERIMENT" == cache ]]; then
  if [[ "$FACTOR_ORDER" == reverse ]]; then
    factors=(G3 F3)
  else
    factors=(F3 G3)
  fi
elif [[ "$FACTOR_ORDER" == reverse ]]; then
  factors=(F3 F2 F1 F0)
else
  factors=(F0 F1 F2 F3)
fi
status=0
for factor in "${factors[@]}"; do
  echo "===== $factor START $(date -u +%FT%TZ) ====="
  case "$factor" in
    F0) app=old-app; rules=old-rules; version=3.47.3; api=36; min=24; compile=36 ;;
    F1) app=old-app; rules=new-rules; version=3.47.3; api=36; min=24; compile=36 ;;
    F2) app=old-app; rules=new-rules; version=3.47.3; api=37.0; min=24; compile=37 ;;
    F3|G3) app=new-app; rules=new-rules; version=3.50.0; api=37.0; min=26; compile=37 ;;
  esac
  if [[ "$factor" == G3 ]]; then
    export ATTRIBUTION_LOCAL_ONLY=0
  else
    export ATTRIBUTION_LOCAL_ONLY=1
  fi
  export RUNNER_TEMP="$base/$factor" APK_APP_ROOT="$GITHUB_WORKSPACE/$app"
  export FLUTTER_ROOT="$base/sdks/$version/flutter" ATTRIBUTION_ANDROID_SDK="$api"
  export ATTRIBUTION_MIN_SDK="$min" ATTRIBUTION_COMPILE_SDK="$compile"
  export RULES_SHA="$(git -C "$GITHUB_WORKSPACE/$rules" rev-parse HEAD)"
  mkdir -p "$RUNNER_TEMP" "$results/$factor"
  ln -sf "$base/bazel" "$RUNNER_TEMP/bazel"
  ln -sfn "$GITHUB_WORKSPACE/$rules" "$APK_APP_ROOT/.ci-rules"
  export GITHUB_OUTPUT="$RUNNER_TEMP/lock-output"
  : > "$GITHUB_OUTPUT"
  echo "factor=$factor app=$(git -C "$APK_APP_ROOT" rev-parse HEAD) rules=$RULES_SHA flutter=$version sdk=$api local_only=$ATTRIBUTION_LOCAL_ONLY" | tee "$results/$factor/identity.txt"
  df -h "$RUNNER_TEMP" | tee "$results/$factor/disk-before.txt"
  start=$(date +%s)
  if python3 "$GITHUB_WORKSPACE/benchmark/ci/benchmark/timing.py" prepare-lock > "$results/$factor/prepare-lock.log" 2>&1; then
    echo "lock_preparation_seconds=$(($(date +%s)-start))" | tee "$results/$factor/lock-seconds.txt"
    export APK_MODULE_LOCK_B64="$(sed -n 's/^module_lock=//p' "$GITHUB_OUTPUT")"
    export APK_LOCK_METADATA="$(sed -n 's/^lock_metadata=//p' "$GITHUB_OUTPUT")"
    if python3 "$GITHUB_WORKSPACE/benchmark/ci/benchmark/timing.py" prepare --engine bazel --scenario cold > "$results/$factor/prepare.log" 2>&1; then
      python3 "$GITHUB_WORKSPACE/benchmark/ci/benchmark/timing.py" run --engine bazel --scenario cold > "$results/$factor/run.log" 2>&1 || status=1
    else
      status=1
    fi
  else
    echo "lock_preparation_seconds=$(($(date +%s)-start))" > "$results/$factor/lock-seconds.txt"
    status=1
  fi
  if [[ -d "$RUNNER_TEMP/apk-timing/logs" ]]; then
    cp -a "$RUNNER_TEMP/apk-timing/logs/." "$results/$factor/"
  fi
  if [[ -f "$RUNNER_TEMP/apk-timing/state.json" ]]; then
    cp "$RUNNER_TEMP/apk-timing/state.json" "$results/$factor/"
  fi
  tree="$RUNNER_TEMP/apk-timing/trees/bazel"
  output="$RUNNER_TEMP/apk-timing/bazel-output-base"
  if [[ -d "$output" && -d "$tree" ]]; then
    (cd "$tree" && HOME="$RUNNER_TEMP/apk-timing/home" "$RUNNER_TEMP/bazel" --nosystem_rc --nohome_rc --noworkspace_rc --output_base="$output" clean --expunge) > "$results/$factor/expunge.log" 2>&1 || status=1
    (cd "$tree" && HOME="$RUNNER_TEMP/apk-timing/home" "$RUNNER_TEMP/bazel" --nosystem_rc --nohome_rc --noworkspace_rc --output_base="$output" shutdown) > "$results/$factor/shutdown.log" 2>&1 || status=1
  fi
  rm -rf "$RUNNER_TEMP"
  df -h "$base" | tee "$results/$factor/disk-after.txt"
  echo "===== $factor END $(date -u +%FT%TZ) ====="
done
exit "$status"
