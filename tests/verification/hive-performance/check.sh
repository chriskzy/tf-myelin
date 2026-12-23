#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
zig=${ZIG:-zig}
[ "$($zig version)" = 0.17.0 ]
"$zig" test src/core/hive_performance_test.zig -lc -O ReleaseSafe
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT INT TERM
cp -R src/core "$scratch/core"
for mutant in domain mirror output; do
    cp src/core/hive_performance.zig "$scratch/core/hive_performance.zig"
    python3 - "$scratch/core/hive_performance.zig" "$mutant" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text()
changes={
 'domain':('if (!exists) {','if (true or !exists) {'),
 'mirror':('ratio(e.timings[5], e.timings[6], e.timings[4], e.timings[7])','ratio(e.timings[0], e.timings[3], e.timings[1], e.timings[2])'),
 'output':(' or !same(e.candidate_output, p.candidate.expected_output)',''),
}
a,b=changes[sys.argv[2]];assert s.count(a)==1;p.write_text(s.replace(a,b))
PY
    if "$zig" test "$scratch/core/hive_performance_test.zig" -lc -O ReleaseSafe > "$scratch/$mutant.log" 2>&1; then echo "$mutant mutant survived" >&2; exit 1; fi
    case "$mutant" in domain) want=waiting;; mirror) want=not_faster;; output) want=quarantined;; esac
    grep -q "expected.*$want" "$scratch/$mutant.log"
    echo "Rejected actual $mutant mutant"
done
