"""Product-level checks through the same JSON dispatcher the UI uses."""

import json

import pytest


@pytest.fixture
def call(core):
    return lambda method, **p: json.loads(core.call(method, json.dumps(p)))


def test_offline_chat_uses_only_the_vault(call):
    call("put", domain="personal", kind="note", text="The wifi password is blue-heron-42")
    out = call("chat", text="what is the wifi password")
    assert out["route"] == "local" and "blue-heron-42" in out["answer"]


def test_statement_stays_local_even_when_cloud_is_allowed(call):
    assert (
        call("import_csv", text="date,description,amount\n2026-11-01,Salary,50000\n")["rows"] == 1
    )
    out = call("chat", text="show my salary")
    assert out["route"] == "local" and "sensitive" in out["why"]


def test_skills_are_searchable(call):
    call(
        "skill_save",
        name="monthly-budget",
        description="Summarise spending by category",
        body="1. read 2. group",
    )
    assert call("skills")[0]["name"] == "monthly-budget"
    assert call("search", query="summarise spending", k=1)[0]["kind"] == "skill"


def test_money_action_needs_the_ui_token(core, call):
    p = call(
        "propose", tool="transfer", domain="personal", args={"amount": 500, "from": "a", "to": "b"}
    )["proposal"]
    with pytest.raises(PermissionError):
        call("execute", id=p, token="forged")
    token = call("approve_proposal", id=p)["token"]
    assert call("execute", id=p, token=token)["simulated"] is True
    with pytest.raises(PermissionError):
        call("execute", id=p, token=token)  # single use


def test_unknown_method_is_an_error(call):
    with pytest.raises(RuntimeError, match="unknown method"):
        call("nope")
