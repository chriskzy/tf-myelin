#!/usr/bin/env python3
"""Test real claim selection, reject disabled guards/error-order variants."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[3]
ZIG=os.environ.get("ZIG","zig")
assert subprocess.check_output([ZIG,"version"],text=True).strip()=="0.17.0"
SOURCE="hive_work_protocol.zig"; TEST="hive_work_protocol_test.zig"
subprocess.run([ZIG,"test",str(ROOT/"src/core"/TEST)],check=True)
mutants=[
    ("permit-identity-bypass",
     "or !permit.matches(r.work)) continue;",
     "or (false and !permit.matches(r.work))) continue;"),
    ("skip-work-budget-validation",
     "r.work.validate(policy) catch continue;",
     "if (false) { r.work.validate(policy) catch continue; }"),
    ("denied-permit-before-clock-overflow",
     "const expires = std.math.add(u64, now, ttl) catch return error.ClockOverflow;\n            if (!permit.ready(policy)) return null;",
     "if (!permit.ready(policy)) return null;\n            const expires = std.math.add(u64, now, ttl) catch return error.ClockOverflow;"),
]
with tempfile.TemporaryDirectory(prefix="myelin-claim-mutations-") as tmp:
    core=Path(tmp)/"core";shutil.copytree(ROOT/"src/core",core)
    p=core/SOURCE; source=p.read_text()
    for name,old,new in mutants:
        assert source.count(old)==1, name
        p.write_text(source.replace(old,new))
        r=subprocess.run([ZIG,"test",str(core/TEST),"--test-filter","cheap claim rejection"],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        assert r.returncode!=0 and "1/1 " in r.stdout and "cheap claim rejection" in r.stdout,r.stdout
        print(f"{name}: runtime test rejected mutant",flush=True)
    p.write_text(source)
    subprocess.run([ZIG,"test",str(core/TEST),"--test-filter","cheap claim rejection"],check=True)
