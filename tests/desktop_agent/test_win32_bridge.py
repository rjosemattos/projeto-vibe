"""Testes da ponte com o Windows usando uma user32 falsa (rodam em qualquer sistema)."""

import os

import pytest

from app.desktop_agent import win32_bridge
from app.desktop_agent.win32_bridge import VK_C, VK_V, Win32Bridge


class FakeUser32:
    """Imita o necessário da user32: teclas, clipboard e janela em foco."""

    def __init__(self, copies: bool = True, title: str = "Prompt Sanitizer - ChatGPT", pid: int = 0):
        self.copies, self.title, self.pid = copies, title, pid
        self.sequence, self.keys = 1, []

    def GetClipboardSequenceNumber(self):
        return self.sequence

    def keybd_event(self, vk, _scan, flags, _extra):
        if flags == 0:
            self.keys.append(vk)
            if vk == VK_C and self.copies:
                self.sequence += 1

    def GetForegroundWindow(self):
        return 42

    def SetForegroundWindow(self, _hwnd):
        return True

    def GetWindowTextLengthW(self, _hwnd):
        return len(self.title)

    def GetWindowTextW(self, _hwnd, buffer, _size):
        buffer.value = self.title

    def GetWindowThreadProcessId(self, _hwnd, pid_ref):
        pid_ref._obj.value = self.pid


@pytest.fixture
def make_bridge(monkeypatch):
    def _make(clipboard: str = "", can_write: bool = True, **user32):
        bridge = Win32Bridge()
        monkeypatch.setattr(win32_bridge, "IS_WINDOWS", True)
        bridge.user32 = FakeUser32(**user32)
        monkeypatch.setattr(bridge, "get_clipboard_text", lambda: clipboard)
        monkeypatch.setattr(bridge, "set_clipboard_text", lambda _text: can_write)
        return bridge

    return _make


def test_old_clipboard_is_never_pasted_when_nothing_was_copied(make_bridge):
    bridge = make_bridge("texto antigo com CPF", copies=False)
    assert bridge.capture_and_replace_active_chat(lambda _t: pytest.fail("não deveria sanitizar")) is None
    assert VK_V not in bridge.user32.keys


@pytest.mark.parametrize("changed, can_write, pastes", [(True, True, True), (False, True, False), (True, False, False)])
def test_pastes_only_a_changed_text_that_reached_the_clipboard(make_bridge, changed, can_write, pastes):
    bridge = make_bridge("prompt", can_write=can_write)
    bridge.capture_and_replace_active_chat(lambda _t: ("limpo", changed))
    assert (VK_V in bridge.user32.keys) is pastes


@pytest.mark.parametrize("pid, is_external", [(0, True), (os.getpid(), False)])
def test_own_window_is_recognized_by_process_and_not_by_title(make_bridge, pid, is_external):
    assert ("ChatGPT" in make_bridge(pid=pid).poll_active_window()[0]) is is_external
