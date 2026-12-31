"""Аппаратные тесты стирают выделенный токен. Условия запуска см. README.md."""

import os
import re
import shlex
import subprocess
import time
import uuid
from pathlib import Path

import pytest

# --- Конфигурация стенда (env → значения по умолчанию) -----------------------

WT_SSH = os.environ.get("WT_SSH", "")
WT_SERIAL = os.environ.get("WT_SERIAL", "").strip()
WT_ALLOW_WIPE = os.environ.get("WT_ALLOW_WIPE", "")
WT_PIN = os.environ.get("WT_PIN", "12345678")
WT_TOOL_DIR = os.environ.get("WT_TOOL_DIR", "/tmp/wallet-tool-test")
WT_SLOT = os.environ.get("WT_SLOT", "")


def ssh_run(script, timeout=180, stdin_text=None):
    """Выполнить shell-строку на машине WT_SSH, вернуть (rc, stdout, stderr)."""
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", WT_SSH, script],
        capture_output=True,
        text=True,
        timeout=timeout,
        input=stdin_text,
    )
    return proc.returncode, proc.stdout, proc.stderr


def remote_tool(args):
    """Запустить ./main на удалённой машине; вернуть (rc, output)."""
    if "--delete-key" in args:
        # Перед каждым удалением (включая teardown) заново проверяем слот.
        target = resolve_wallet()
        if "--wallet-id" not in args or str(args[args.index("--wallet-id") + 1]) != str(target["slot"]):
            pytest.fail("Слот тестового токена изменился. Удаление отменено.")
    script = (
        f"cd {shlex.quote(WT_TOOL_DIR)} && ./main "
        + " ".join(shlex.quote(str(a)) for a in args)
    )
    rc, out, err = ssh_run(script)
    return rc, out + err


# --- Скип e2e при обычном прогоне репо ---------------------------------------


def pytest_configure(config):
    config.addinivalue_line("markers", "e2e: проверка на выделенном аппаратном токене")


def pytest_collection_modifyitems(config, items):
    e2e_items = [i for i in items if os.sep + "e2e" + os.sep in str(i.fspath)]
    if not e2e_items:
        return
    args = [str(a) for a in config.args]
    explicit = any(re.search(r"(^|/)tests/e2e(/|$)", a) for a in args)
    if not explicit:
        skip = pytest.mark.skip(
            reason="Для E2E нужен выделенный тестовый токен, см. tests/e2e/README.md"
        )
        for item in e2e_items:
            item.add_marker(skip)


# --- Фикстуры ----------------------------------------------------------------


def force_delete_all(wallet):
    """Стереть ВСЕ объекты токена (--delete-key --force).

    Токен фиксирует изменения асинхронно: после команды ждём, пока
    листинг действительно опустеет.
    """
    rc, out = remote_tool(
        ["--delete-key", "--force", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
    )
    assert rc == 0, f"--delete-key --force упал: {out}"
    deadline = time.monotonic() + 20
    listing = ""
    while True:
        rc, listing = remote_tool(
            ["--list-keys", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
        )
        if rc == 0 and "Ключ №" not in listing:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"токен не опустел за 20с после --force: {listing}")
        time.sleep(1.0)


def check_configuration():
    if not WT_SSH:
        pytest.skip("Не задана SSH-цель стенда WT_SSH")
    if not WT_SERIAL or WT_SERIAL.lower() == "auto" or WT_ALLOW_WIPE != "1":
        pytest.fail("Для очистки тестового токена нужны точный WT_SERIAL и WT_ALLOW_WIPE=1")


def resolve_wallet():
    """Разрешаем только один точный серийный номер, даже при заданном слоте."""
    check_configuration()
    rc, out = remote_tool(["--list-wallets"])
    if rc != 0:
        pytest.fail("Не удалось получить список токенов")
    matches = []
    for block in re.split(r"(?m)^[ \t]*Кошелёк в слоте ", out)[1:]:
        slot = re.match(r"(\d+):[ \t]*$", block, re.M)
        serials = re.findall(r"(?m)^[ \t]*Серийный номер:[ \t]*(\S+)[ \t]*$", block)
        if slot and serials == [WT_SERIAL]:
            matches.append(int(slot[1]))
    if len(matches) != 1 or (WT_SLOT and str(matches[0]) != WT_SLOT):
        pytest.fail("Не удалось однозначно подтвердить серийный номер и слот тестового токена")
    return {"slot": matches[0], "serial": WT_SERIAL}


@pytest.fixture(scope="session")
def tool_ready():
    check_configuration()
    rc, out = remote_tool(["--library-info"])
    assert rc == 0, f"--library-info упал: {out}"
    assert "Cryptoki Version" in out, f"Неожиданный вывод --library-info: {out}"
    return True


@pytest.fixture(scope="session")
def wallet(tool_ready):
    resolved = resolve_wallet()
    force_delete_all(resolved)
    yield resolved
    force_delete_all(resolved)


@pytest.fixture()
def unique_key():
    """Уникальные CKA_ID/CKA_LABEL для создаваемого ключа."""
    tag = uuid.uuid4().hex[:8]
    return {"id": f"e2e-{tag}", "label": f"wt-e2e-{tag}"}


# --- Хелперы работы с ключами ------------------------------------------------


def list_keys(wallet):
    rc, out = remote_tool(
        ["--list-keys", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
    )
    assert rc == 0, f"--list-keys упал: {out}"
    return out


def key_number_by_id(out, key_id):
    """Номер ключа (key-number) по CKA_ID из вывода --list-keys, или None."""
    for block in out.split("Ключ №")[1:]:
        m = re.match(r"\d+ \(key-number=(\d+)\)", block)
        if m and re.search(rf"CKA_ID: {re.escape(key_id)}\s*$", block, re.M):
            return int(m.group(1))
    return None


def wait_key_state(wallet, key_id, present=True, timeout=20, interval=1.0):
    """Дождаться появления/исчезновения ключа в листинге.

    Токен фиксирует изменения асинхронно: сразу после generate/delete
    повторный --list-keys из новой сессии иногда возвращает устаревший
    список. Опрашиваем с интервалом до timeout секунд.
    """
    deadline = time.monotonic() + timeout
    last = ""
    while True:
        out = list_keys(wallet)
        if (key_number_by_id(out, key_id) is not None) == present:
            return out
        last = out
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"ключ {key_id!r} не {'появился' if present else 'исчез'} "
                f"за {timeout}с; последний листинг: {last}"
            )
        time.sleep(interval)


def generate_key(wallet, key):
    rc, out = remote_tool(
        [
            "--generate-key", "secp256",
            "--wallet-id", str(wallet["slot"]),
            "--pin", WT_PIN,
            "--key-id", key["id"],
            "--key-label", key["label"],
        ]
    )
    assert rc == 0 and "успешно сгенерирована" in out, f"generate-key упал: {out}"


def cleanup_key(wallet, key):
    """Удалить тестовый ключ, если он остался на токене (best effort)."""
    try:
        out = list_keys(wallet)
        num = key_number_by_id(out, key["id"])
        if num is not None:
            remote_tool(
                [
                    "--delete-key", "--key-number", str(num),
                    "--wallet-id", str(wallet["slot"]),
                    "--pin", WT_PIN,
                ]
            )
    except Exception:  # noqa: BLE001 — cleanup не должен маскировать результат теста
        pass


def verify_signature_remotely(wallet, key_id, sig_hex, data_text):
    """Верифицировать подпись на машине стенда (ctypes + openssl). Returns bool."""
    rc, out, err = ssh_run(
        f"cd {shlex.quote(WT_TOOL_DIR)} && python3 - "
        f"{wallet['slot']} {shlex.quote(WT_PIN)} "
        f"{key_id.encode().hex()} {sig_hex} {shlex.quote(data_text)}",
        stdin_text=Path(__file__).with_name("verify_signature.py").read_text(encoding="utf-8"),
    )
    if rc != 0:
        return False
    return "E2E-VERIFY: OK" in out
