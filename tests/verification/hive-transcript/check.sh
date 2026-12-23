#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
zig=${ZIG:-zig}
[ "$($zig version)" = 0.17.0 ]
"$zig" test src/core/hive_result_quorum_test.zig -lc
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT INT TERM
cp -R src/core "$scratch/core"
python3 - "$scratch/core/hive_result_quorum.zig" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text();needle='or !same(v.producer_receipt, plan.producer_receipt)';assert s.count(needle)==1;p.write_text(s.replace(needle,''))
PY
if "$zig" test "$scratch/core/hive_result_quorum_test.zig" -lc > "$scratch/mutation.log" 2>&1; then echo 'stale receipt mutant survived' >&2; exit 1; fi
grep -q 'expected error.WrongEvidence' "$scratch/mutation.log"
cp src/core/hive_result_quorum.zig "$scratch/core/hive_result_quorum.zig"
python3 - "$scratch/core/hive_result_quorum.zig" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text();needle='if (i > 0 and same(leaf, leaves[i - 1])) continue;';assert s.count(needle)==1;p.write_text(s.replace(needle,'if (false and i > 0 and same(leaf, leaves[i - 1])) continue;'))
PY
if "$zig" test "$scratch/core/hive_result_quorum_test.zig" -lc > "$scratch/mutation2.log" 2>&1; then echo 'duplicate transcript mutant survived' >&2; exit 1; fi
grep -q 'expected' "$scratch/mutation2.log"
echo 'Real code rejected stale-receipt and duplicate-transcript mutations.'
