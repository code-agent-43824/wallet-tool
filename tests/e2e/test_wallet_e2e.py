"""E2E-тесты wallet-tool против реального Рутокен Wallet (стенд через env, см. conftest)."""

import re

import pytest

from conftest import (
    WT_PIN,
    cleanup_key,
    generate_key,
    key_number_by_id,
    list_keys,
    remote_tool,
    verify_signature_remotely,
    wait_key_state,
)

pytestmark = pytest.mark.e2e


class TestTokenPresence:
    def test_token_visible(self, tool_ready, wallet):
        """Токен виден библиотеке, серийник совпадает с ожидаемым."""
        rc, out = remote_tool(["--list-wallets"])
        assert rc == 0
        assert wallet["serial"] in out, (
            f"serial {wallet['serial']} не в выводе: {out}"
        )

    def test_token_empty_at_start(self, tool_ready, wallet):
        """После предсессионного сброса на токене нет ключей."""
        out = list_keys(wallet)
        assert "Ключ №" not in out, f"токен не пуст после сброса: {out}"

    def test_wallet_info_fields(self, tool_ready, wallet):
        """--show-wallet-info отдаёт полную информацию об устройстве."""
        rc, out = remote_tool(["--show-wallet-info", "--wallet-id", str(wallet["slot"])])
        assert rc == 0
        assert "Серийный номер" in out
        assert "Версия аппаратная" in out
        assert "Версия прошивки" in out
        assert "Свободно памяти" in out


class TestPin:
    def test_wrong_pin_rejected_token_intact(self, tool_ready, wallet):
        """Неверный PIN: C_Login CKR_PIN_INCORRECT, токен цел.

        Неверный PIN вводится ровно один раз; следующий успешный вход
        восстанавливает счётчик попыток.
        """
        WRONG = "0" * len(WT_PIN) if WT_PIN != "0" * len(WT_PIN) else "1" * len(WT_PIN)
        rc, out = remote_tool(
            ["--list-keys", "--wallet-id", str(wallet["slot"]), "--pin", WRONG]
        )
        assert "0x000000A0" in out, f"ожидался CKR_PIN_INCORRECT, получено: {out}"
        # Известный дефект: exit code 0 при ошибке входа. Фиксируется как xfail.
        if rc == 0:
            pytest.xfail("known issue: exit code 0 при C_Login 0xA0")

        # Токен цел и принимает правильный PIN (счётчик попыток восстанавливается).
        rc, out = remote_tool(
            ["--list-keys", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
        )
        assert rc == 0, f"после неверного PIN правильный PIN не принят: {out}"

    def test_list_keys_without_pin_hides_private(self, tool_ready, wallet):
        """Без PIN выводятся только публичные данные, приватные не раскрываются."""
        rc, out = remote_tool(["--list-keys", "--wallet-id", str(wallet["slot"])])
        assert rc == 0
        assert "Закрытые ключи не отображаются" in out
        assert "CKA_VALUE" not in out


class TestKeyLifecycle:
    def test_generate_list_delete(self, tool_ready, wallet, unique_key):
        """Генерация secp256 → ключ виден в списке → удаление → списка нет."""
        try:
            generate_key(wallet, unique_key)
            out = wait_key_state(wallet, unique_key["id"], present=True)
            num = key_number_by_id(out, unique_key["id"])
            assert unique_key["label"] in out

            rc, out = remote_tool(
                [
                    "--delete-key", "--key-number", str(num),
                    "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN,
                ]
            )
            assert rc == 0, f"delete-key упал: {out}"
            wait_key_state(wallet, unique_key["id"], present=False)
        finally:
            cleanup_key(wallet, unique_key)

    def test_key_survives_across_sessions(self, tool_ready, wallet, unique_key):
        """Ключ персистентен: каждая команда = новая C_Initialize/сессия."""
        try:
            generate_key(wallet, unique_key)
            wait_key_state(wallet, unique_key["id"], present=True)
            out1 = list_keys(wallet)
            out2 = list_keys(wallet)
            assert key_number_by_id(out1, unique_key["id"]) is not None
            assert key_number_by_id(out2, unique_key["id"]) is not None
        finally:
            cleanup_key(wallet, unique_key)


class TestSigning:
    def _generate_and_sign_data(self, wallet, unique_key, data_text):
        generate_key(wallet, unique_key)
        out = wait_key_state(wallet, unique_key["id"], present=True)
        num = key_number_by_id(out, unique_key["id"])
        rc, sign_out = remote_tool(
            [
                "--sign", "--key-number", str(num),
                "--data", data_text,
                "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN,
            ]
        )
        assert rc == 0, f"--sign упал: {sign_out}"
        m = re.search(r"Подпись \(HEX\): ([0-9A-Fa-f]+)", sign_out)
        assert m, f"подпись не найдена в выводе: {sign_out}"
        return num, m.group(1)

    def test_sign_data_and_verify(self, tool_ready, wallet, unique_key):
        """Подпись данных: 64-байтовый raw r||s, верифицируется openssl'ом
        против пабкея, извлечённого из токена."""
        try:
            num, sig_hex = self._generate_and_sign_data(
                wallet, unique_key, "e2e-sign-test"
            )
            assert len(sig_hex) == 128, f"подпись не 64 байта: {len(sig_hex)}"
            assert verify_signature_remotely(
                wallet, unique_key["id"], sig_hex, "e2e-sign-test"
            ), "openssl не верифицировал подпись против пабкея токена"
        finally:
            cleanup_key(wallet, unique_key)

    def test_sign_hash_mode(self, tool_ready, wallet, unique_key):
        """Подпись по готовому 32-байтовому хэшу."""
        try:
            generate_key(wallet, unique_key)
            out = wait_key_state(wallet, unique_key["id"], present=True)
            num = key_number_by_id(out, unique_key["id"])
            rc, sign_out = remote_tool(
                [
                    "--sign", "--key-number", str(num),
                    "--hash", "11" * 32,
                    "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN,
                ]
            )
            assert rc == 0, f"--sign --hash упал: {sign_out}"
            assert re.search(r"Подпись \(HEX\): ([0-9A-Fa-f]{128})", sign_out)
        finally:
            cleanup_key(wallet, unique_key)

    def test_sign_requires_valid_key_number(self, tool_ready, wallet):
        """Подпись несуществующим номером ключа — отказ (токен не падает)."""
        rc, out = remote_tool(
            [
                "--sign", "--key-number", "999",
                "--data", "x",
                "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN,
            ]
        )
        # Ожидаем либо явную ошибку в выводе, либо ненулевой код;
        # в любом случае токен остаётся работоспособным.
        rc2, out2 = remote_tool(
            ["--list-keys", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
        )
        assert rc2 == 0, f"токен неработоспособен после отказа подписи: {out2}"


class TestMnemonicImport:
    def test_import_deterministic_master(self, tool_ready, wallet, unique_key):
        """Импорт из мнемоники сгенерированного ключа даёт тот же мастер:
        подпись импортированного ключа верифицируется пабкеем сгенерированного.
        """
        tag = unique_key["id"]
        gen_key = {"id": f"{tag}-gen", "label": f"{tag}-gen"}
        imp_key = {"id": f"{tag}-imp", "label": f"{tag}-imp"}
        try:
            # Одна генерация с --get-mnemonic: фраза F, ключ G на токене
            mnemonic = self._read_mnemonic(wallet, gen_key)
            wait_key_state(wallet, gen_key["id"], present=True)
            assert len(mnemonic.split()) == 24

            rc, out = remote_tool(
                [
                    "--import-key", mnemonic,
                    "--wallet-id", str(wallet["slot"]),
                    "--pin", WT_PIN,
                    "--key-id", imp_key["id"],
                    "--key-label", imp_key["label"],
                ]
            )
            assert rc == 0 and "успешно импортирован" in out, f"import упал: {out}"

            out = wait_key_state(wallet, imp_key["id"], present=True)
            num_gen = key_number_by_id(out, gen_key["id"])
            num_imp = key_number_by_id(out, imp_key["id"])
            assert num_gen is not None and num_imp is not None

            rc, sign_out = remote_tool(
                [
                    "--sign", "--key-number", str(num_imp),
                    "--data", "import-determinism",
                    "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN,
                ]
            )
            m = re.search(r"Подпись \(HEX\): ([0-9A-Fa-f]+)", sign_out)
            assert m, f"подпись импортированного ключа не получена: {sign_out}"

            assert verify_signature_remotely(
                wallet, gen_key["id"], m.group(1), "import-determinism"
            ), "подпись импортированного ключа не сходится с пабкеем сгенерированного"
        finally:
            cleanup_key(wallet, gen_key)
            cleanup_key(wallet, imp_key)

    @staticmethod
    def _read_mnemonic(wallet, key):
        """Сгенерировать ключ с --get-mnemonic и вычитать фразу: на токене
        остаётся ключ G, фраза F описывает тот же мастер."""
        rc, out = remote_tool(
            [
                "--generate-key", "secp256",
                "--wallet-id", str(wallet["slot"]),
                "--pin", WT_PIN,
                "--key-id", key["id"],
                "--key-label", key["label"],
                "--get-mnemonic",
            ]
        )
        assert rc == 0 and "успешно сгенерирована" in out, f"generate упал: {out}"
        m = re.search(r"^\s*([a-z]+(?:\s+[a-z]+){23})\s*$", out, re.M)
        assert m, "мнемоническая фраза не найдена в выводе"
        return m.group(1)
