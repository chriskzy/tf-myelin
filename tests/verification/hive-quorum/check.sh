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
p=Path(sys.argv[1]);s=p.read_text();needle='if (!domain_seen) {';assert s.count(needle)==1;p.write_text(s.replace(needle,'if (true or !domain_seen) {'))
PY
if "$zig" test "$scratch/core/hive_result_quorum_test.zig" -lc > "$scratch/mutation.log" 2>&1; then echo 'duplicate-domain mutant survived' >&2;exit 1;fi
grep -q 'expected.*waiting' "$scratch/mutation.log"
cp src/core/hive_result_quorum.zig "$scratch/core/hive_result_quorum.zig"
python3 - "$scratch/core/hive_result_quorum.zig" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text();needle='if (conflict) .quarantined';assert s.count(needle)==1;p.write_text(s.replace(needle,'if (false and conflict) .quarantined'))
PY
if "$zig" test "$scratch/core/hive_result_quorum_test.zig" -lc > "$scratch/mutation2.log" 2>&1; then echo 'quarantine bypass mutant survived' >&2;exit 1;fi
grep -q 'expected.*quarantined' "$scratch/mutation2.log"
echo 'Real code rejected duplicate-domain and quarantine-bypass mutations.'
