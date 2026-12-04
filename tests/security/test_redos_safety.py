"""Testes que garantem que as regex são imunes a ReDoS (negação de serviço por expressão regular)."""

import time

import pytest

from app.desktop_agent.service import DesktopSanitizerService
from app.detection.engine import DetectionEngine


def test_redos_adversarial_email_pattern():
    engine = DetectionEngine()
    # Gatilho típico de ReDoS: prefixos alfanuméricos longos e repetitivos sem domínio no final
    adversarial_text = ("a" * 2000) + "@" + ("b" * 2000) + "!@#$%^&*"

    start = time.perf_counter()
    results = engine.analyze(adversarial_text)
    duration = time.perf_counter() - start

    # Precisa terminar rápido (< 0,2 s), provando que não há backtracking catastrófico
    assert duration < 0.2
    assert isinstance(results, list)


def test_redos_adversarial_cpf_spaces():
    engine = DetectionEngine()
    # Sequências longas de espaços e dígitos
    adversarial_text = "c - p - f : " + (" " * 1000) + ("9" * 1000) + " - 00"

    start = time.perf_counter()
    results = engine.analyze(adversarial_text)
    duration = time.perf_counter() - start

    assert duration < 0.2


def test_redos_adversarial_credentials_pattern():
    engine = DetectionEngine()
    # Aspas aninhadas e atribuições repetitivas
    adversarial_text = 'password="' + ("a=" * 1000) + '" secret="' + ("b:" * 1000)

    start = time.perf_counter()
    results = engine.analyze(adversarial_text)
    duration = time.perf_counter() - start

    assert duration < 0.2



@pytest.mark.parametrize("unit", ["a", "1234567890 ", "123.456.789-09;fulano@empresa.com;\n", "senha=Abc12345;\n", "a.", "1."])
def test_large_clipboard_is_sanitized_quickly(unit, tmp_path):
    """Planilhas e textos longos sem espaço (ex.: base64) não podem travar o agente."""
    service = DesktopSanitizerService(storage_path=tmp_path / "rules.enc.json")
    text = (unit * 200_000)[:200_000]
    start = time.perf_counter()
    service.sanitize_prompt(text)
    assert time.perf_counter() - start < 5
