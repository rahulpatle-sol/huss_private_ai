"""Saturday demo: run with `uv run python scripts/demo.py`."""

import tempfile

import pao_core

with tempfile.TemporaryDirectory() as d:
    core = pao_core.Core.open(d, "demo passphrase")
    rid = core.put("personal", "statement", b"HDFC acct 123456789012, balance 1200")
    print("1. stored sealed record     :", rid[:8], "...")

    pending = core.request_grant(
        "app:budget", ["vault:read:statement", pao_core.EGRESS_SCOPE], "monthly budget", 300
    )
    print("2. silence is no            :", core.check(pending, "vault:read:statement"))

    grant = core.approve(pending)  # the human clicks Approve
    print("3. after approval           :", core.check(grant, "vault:read:statement"))
    print("4. out of scope             :", core.check(grant, "vault:read:health"))

    data = core.read(grant, rid)
    rid2, red = core.release(grant, data.decode())
    print("5. leaves device as         :", red)
    print("6. rehydrated locally       :", core.rehydrate(rid2, red))

    core.revoke(grant)
    print("7. after revoke             :", core.check(grant, "vault:read:statement"))
    print("8. audit chain intact       :", core.verify_audit())
