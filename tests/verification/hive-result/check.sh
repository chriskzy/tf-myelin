#!/bin/sh
# Real Zig 0.17.0 receipt tests and deliberately broken source checks.
set -eu
cd "$(dirname "$0")/../../.."
zig=${ZIG:-zig}
[ "$($zig version)" = 0.17.0 ]
"$zig" test src/core/hive_result_receipt_test.zig -lc
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT INT TERM
cp -R src/core "$scratch/core"
python3 - "$scratch/core/hive_result_receipt.zig" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text();needle='try crypto.verify(&worker.public_key, &signingBytes(r), &signature_b64);';assert s.count(needle)==1;p.write_text(s.replace(needle,'_ = signature_b64;'))
PY
if "$zig" test "$scratch/core/hive_result_receipt_test.zig" -lc > "$scratch/mutation.log" 2>&1; then
    echo 'signature bypass mutation survived' >&2; exit 1
fi
grep -q 'expected error.InvalidSignature' "$scratch/mutation.log"
printf '%s\n' 'Signature-verification bypass rejected by the real test.'
cp src/core/hive_result_receipt.zig "$scratch/core/hive_result_receipt.zig"
python3 - "$scratch/core/hive_result_receipt.zig" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text();needle='if (status == .duplicate) return error.MissingRetainedReceipt;';assert s.count(needle)==1;p.write_text(s.replace(needle,'_ = status;'))
PY
if "$zig" test "$scratch/core/hive_result_receipt_test.zig" -lc > "$scratch/mutation2.log" 2>&1; then
    echo 'missing durable evidence mutation survived' >&2; exit 1
fi
grep -q 'expected error.MissingRetainedReceipt' "$scratch/mutation2.log"
printf '%s\n' 'Missing-retained-evidence bypass rejected by the real test.'
