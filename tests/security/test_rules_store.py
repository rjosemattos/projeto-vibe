"""Testes do cofre de regras: adulteração, migração de versões antigas e recuperação automática."""

import json

import pytest

from app.core.crypto import _LEGACY_AES_KEY, RuleCryptoService
from app.desktop_agent.service import UNREADABLE_TERM, DesktopSanitizerService, RulesStoreError


@pytest.fixture
def service(tmp_path):
    return DesktopSanitizerService(storage_path=tmp_path / "rules.enc.json")


def _reload(service):
    return DesktopSanitizerService(storage_path=service.storage_path)


def _edit_file(service, change):
    data = json.loads(service.storage_path.read_text(encoding="utf-8"))
    change(data)
    service.storage_path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    "field, value", [("replacement_tag", "CESAR"), ("case_sensitive", True), ("match_whole_word", False)]
)
def test_changing_readable_fields_in_the_file_is_detected(service, field, value):
    service.create_rule("CESAR", "[EMPRESA]")
    _edit_file(service, lambda data: data[0].update({field: value}))
    assert _reload(service).list_rules()[0].masked_term == UNREADABLE_TERM


def test_old_format_record_is_rejected_inside_a_current_vault(service):
    service.create_rule("CESAR", "[EMPRESA]")
    service.create_rule("Vibe", "[PROJETO]")
    forged = RuleCryptoService(master_key=_LEGACY_AES_KEY).encrypt("qualquer")
    _edit_file(service, lambda data: data[0].update(encrypted_term=forged))
    assert [r.masked_term for r in _reload(service).list_rules()] == [UNREADABLE_TERM, "V**e"]


@pytest.mark.parametrize("key", [None, _LEGACY_AES_KEY])
def test_old_vault_is_migrated_and_keeps_working(service, key):
    service.create_rule("CESAR", "[EMPRESA]")
    old_payload = RuleCryptoService(master_key=key).encrypt("CESAR")
    _edit_file(service, lambda data: data[0].update(encrypted_term=old_payload, term_blind_index="antigo"))

    migrated = _reload(service)
    assert migrated.sanitize_prompt("oi CESAR").sanitized_text == "oi [EMPRESA]"
    with pytest.raises(ValueError, match="já está cadastrado"):
        migrated.create_rule("cesar", "[OUTRA]")
    assert old_payload not in service.storage_path.read_text(encoding="utf-8")
    assert _reload(service).list_rules()[0].masked_term == "C***R"


def test_corrupt_vault_is_restored_from_automatic_copy(service):
    service.create_rule("CESAR", "[EMPRESA]")
    service.storage_path.write_text("{quebrado", encoding="utf-8")
    assert _reload(service).list_rules()[0].masked_term == "C***R"
    assert _reload(service).list_rules()[0].masked_term == "C***R"
    assert service.storage_path.with_suffix(".corrupt").exists()


def test_deleted_rule_does_not_stay_in_automatic_copy(service):
    rule = service.create_rule("CESAR", "[EMPRESA]")
    service.delete_rule(rule.id)
    assert json.loads(service.storage_path.with_suffix(".bak").read_text(encoding="utf-8")) == []


def test_update_saves_once_and_rejected_update_changes_nothing(service, monkeypatch):
    rule = service.create_rule("CESAR", "[EMPRESA]")
    service.create_rule("Vibe", "[PROJETO]")
    with pytest.raises(ValueError):
        service.update_rule(rule.id, term="vibe")
    assert service.list_rules()[0] == rule

    saves = []
    monkeypatch.setattr(service, "_save_encrypted_store", lambda: saves.append(1))
    assert service.update_rule(rule.id, replacement_tag="[NOVA]").replacement_tag == "[NOVA]"
    assert saves == [1]

    def fail():
        raise RulesStoreError("disco cheio")

    monkeypatch.setattr(service, "_save_encrypted_store", fail)
    with pytest.raises(RulesStoreError):
        service.update_rule(rule.id, term="Outro", replacement_tag="[FALHOU]")
    assert service.list_rules()[0].replacement_tag == "[NOVA]"
    assert service.sanitize_prompt("CESAR").sanitized_text == "[NOVA]"


def test_unreadable_rule_can_be_fixed_by_typing_the_term_again(service):
    rule = service.create_rule("CESAR", "[EMPRESA]")
    _edit_file(service, lambda data: data[0].update(replacement_tag="[X1]"))
    damaged = _reload(service)
    with pytest.raises(ValueError, match="ilegível"):
        damaged.update_rule(rule.id, replacement_tag="[EMPRESA]")
    assert damaged.update_rule(rule.id, term="CESAR", replacement_tag="[EMPRESA]").masked_term == "C***R"
