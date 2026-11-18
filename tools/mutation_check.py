"""Sprint 3 mutation check: re-introduces one defect at a time into crypto_layer.py and confirms
the Sprint 3 suite catches it. Run from the CASHP folder:  python3 tools/mutation_check.py"""
import os, shutil, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M = [
 ("CL-015 grace '<=' -> '<'", "elif now <= stored.expires_at + GRACE_PERIOD_S:", "elif now < stored.expires_at + GRACE_PERIOD_S:"),
 ("CL-016 lock removed (D1/D2)", "self._lock = threading.RLock()", "import contextlib; self._lock = contextlib.nullcontext()"),
 ("CL-018 rotation skips revocation", "                tok.state = TokenState.REVOKED\n                revoked.append(tid)", "                revoked.append(tid)"),
 ("CL-019 verifier ignores prev link", "if entry.prev_hash != prev:", "if False:"),
 ("CL-020 no session check", "if stored.session_id != expected_session:", "if False:"),
 ("CL-021 key ignores device_id", 'context = f"{session_id}:{device_id}".encode()', 'context = f"{session_id}".encode()'),
 ("CL-022 unknown session raises", '                return 0\n            count = 0', '                raise KeyError(session_id)\n            count = 0'),
 ("S3-X1 presented token not checked (D4)", "if self._canonical(token) != self._canonical(stored) or \\\n                not hmac.compare_digest(token.hmac_signature, stored.hmac_signature):", "if False:"),
 ("S3-X2 revoked session may issue (D5)", "if self._sessions.get(session_id) == SessionState.REVOKED:\n            raise PermissionError(f\"Session '{session_id}' is revoked; re-register before issuing tokens.\")", "pass"),
]
# Note: reverting the list() copy in rotate_key is an equivalent mutant while the lock is held,
# so it is not listed; CL-016c covers the original crash with the lock removed.
caught = 0
for name, old, new in M:
    d = os.path.join(tempfile.mkdtemp(), "cashp"); shutil.copytree(os.path.join(ROOT, "cashp"), d)
    p = os.path.join(d, "crypto_layer.py"); s = open(p).read()
    assert s.count(old) == 1, f"mutation anchor not unique: {name}"
    open(p, "w").write(s.replace(old, new))
    r = subprocess.run([sys.executable, "test_sprint3.py"], cwd=d, capture_output=True, text=True)
    tail = [l for l in r.stderr.splitlines() if l.startswith(("OK", "FAILED"))]
    caught += r.returncode != 0
    print(f"{'CAUGHT' if r.returncode else 'MISSED'}  {name:42s} -> {tail[-1] if tail else '?'}")
print(f"\n{caught}/{len(M)} injected defects caught")
sys.exit(0 if caught == len(M) else 1)
