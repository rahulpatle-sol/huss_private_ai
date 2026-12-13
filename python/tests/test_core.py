import sqlite3

import pao_core
import pytest


# ---- vault (M1, M2) -------------------------------------------------------
def test_roundtrip_and_persistence(tmp_path):
    c = pao_core.Core.open(str(tmp_path), "pw-one")
    rid = c.put("personal", "statement", b"balance: 1200")
    assert c.get(rid) == b"balance: 1200"
    del c
    assert pao_core.Core.open(str(tmp_path), "pw-one").get(rid) == b"balance: 1200"


def test_wrong_passphrase_fails_at_open(tmp_path):
    pao_core.Core.open(str(tmp_path), "right")
    with pytest.raises(RuntimeError, match="wrong passphrase"):
        pao_core.Core.open(str(tmp_path), "wrong")


def test_plaintext_never_on_disk(tmp_path):
    c = pao_core.Core.open(str(tmp_path), "pw")
    c.put("personal", "note", b"SUPER-SECRET-MARKER")
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("vault.db*"))  # main file + WAL
    assert len(raw) > 0 and b"SUPER-SECRET-MARKER" not in raw


def test_moved_domain_is_detected(tmp_path):
    c = pao_core.Core.open(str(tmp_path), "pw")
    rid = c.put("personal", "note", b"private")
    with sqlite3.connect(tmp_path / "vault.db") as db:
        db.execute("UPDATE records SET domain='work' WHERE id=?", (rid,))
    with pytest.raises(RuntimeError, match="decryption failed"):
        c.get(rid)


def test_bad_domain_rejected(core):
    with pytest.raises(ValueError, match="unknown domain"):
        core.put("secret", "note", b"x")


# ---- consent (M5): silence is no -------------------------------------------
def test_silence_is_deny(core):
    pending = core.request_grant("app:demo", ["vault:read:statement"], "budget", 600)
    assert core.check(pending, "vault:read:statement") == "deny"  # pending id is not a grant


def test_approve_allows_only_granted_scope(core, grant_for):
    g = grant_for(["vault:read:statement"])
    assert core.check(g, "vault:read:statement") == "allow"
    assert core.check(g, "vault:read:health") == "deny"


def test_expired_grant_denies(core, grant_for):
    assert core.check(grant_for(["x"], ttl_s=-1), "x") == "deny"


def test_revoke_denies(core, grant_for):
    g = grant_for(["x"])
    assert core.check(g, "x") == "allow"
    core.revoke(g)
    assert core.check(g, "x") == "deny"


def test_denied_request_cannot_be_approved(core):
    pending = core.request_grant("app:demo", ["x"], "p", 60)
    core.deny(pending)
    with pytest.raises(ValueError):
        core.approve(pending)


def test_scoped_read_needs_grant_and_leaves_receipt(core, grant_for):
    rid = core.put("personal", "statement", b"rows")
    with pytest.raises(PermissionError):
        core.read("no-such-grant", rid)
    g = grant_for(["vault:read:statement"])
    assert core.read(g, rid) == b"rows"
    other = core.put("personal", "health", b"private")
    with pytest.raises(PermissionError, match="out of scope"):
        core.read(g, other)
    assert core.verify_audit()


# ---- audit ------------------------------------------------------------------
def test_audit_chain_detects_edit(tmp_path):
    c = pao_core.Core.open(str(tmp_path), "pw")
    g = c.approve(c.request_grant("app:demo", ["x"], "p", 60))
    c.check(g, "x")
    assert c.verify_audit()
    with sqlite3.connect(tmp_path / "audit.db") as db:
        db.execute("UPDATE audit SET event=replace(event,'allow','deny') WHERE seq=3")
    assert not c.verify_audit()


def test_audit_chain_detects_deleted_row(tmp_path):
    c = pao_core.Core.open(str(tmp_path), "pw")
    g = c.approve(c.request_grant("app:demo", ["x"], "p", 60))
    c.check(g, "x")
    with sqlite3.connect(tmp_path / "audit.db") as db:
        db.execute("DELETE FROM audit WHERE seq=2")
    assert not c.verify_audit()


# ---- gateway (M8) -----------------------------------------------------------
SRC = "Mail a@b.com about account 123456789012 or call +91 98765 43210"


def test_release_needs_grant(core):
    with pytest.raises(PermissionError):
        core.release("no-such-grant", SRC)


def test_redaction_roundtrip_and_no_leak(core, grant_for):
    g = grant_for([pao_core.EGRESS_SCOPE])
    rid, red = core.release(g, SRC)
    for secret in ("a@b.com", "123456789012", "98765 43210"):
        assert secret not in red
    assert core.rehydrate(rid, f"ok: {red}") == f"ok: {SRC}"
    with pytest.raises(ValueError):  # token map is single use
        core.rehydrate(rid, red)


def test_egress_receipt_has_hash_not_payload(tmp_path):
    c = pao_core.Core.open(str(tmp_path), "pw")
    g = c.approve(c.request_grant("app:demo", [pao_core.EGRESS_SCOPE], "p", 60))
    c.release(g, SRC)
    log = (
        sqlite3.connect(tmp_path / "audit.db")
        .execute("SELECT group_concat(event) FROM audit")
        .fetchone()[0]
    )
    assert "payload_sha256" in log and "a@b.com" not in log and "123456789012" not in log
