#!/usr/bin/env bash
# One profile, one call, a printable table. For a live demonstration.
#
#   ./demo_guess.sh /root/req.json fast
#
# The service holds the model in memory, so the first call after a restart pays the load and
# every call after that is generation only. Timing is printed because the number is part of
# the story: ten passes, fifty beams per pass.
set -euo pipefail

REQ=${1:-/root/req.json}
MODE=${2:-fast}
URL=${PASSLLM_URL:-http://127.0.0.1:8000}

echo "== health"
curl -s -m 10 "$URL/health"
echo
echo "== profile"
cat "$REQ"
echo
# The mode lives in the payload, so set it there rather than trusting the request file.
python3 - "$REQ" "$MODE" <<'PY'
import json, sys
path, mode = sys.argv[1], sys.argv[2]
d = json.load(open(path))
d["mode"] = mode
json.dump(d, open("/tmp/demo_req.json", "w"))
PY

echo "== guessing ($MODE)"
start=$(date +%s)
curl -s -m 900 -X POST "$URL/guess" -H 'Content-Type: application/json' -d @/tmp/demo_req.json -o /tmp/demo_resp.json
end=$(date +%s)
python3 - <<'PY'
import json
d = json.load(open("/tmp/demo_resp.json"))
print(f"candidates: {d['count']}   mode: {d['mode']}   generation: {d['seconds']}s")
print()
print(f"{'#':>3}  {'password':<24} log score")
for i, c in enumerate(d["candidates"][:15], 1):
    print(f"{i:>3}  {c['password']:<24} {c['log_score']:.3f}")
PY
echo
echo "wall clock: $((end-start))s"
