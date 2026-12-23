"""``AesGcmFieldCipher``: AES-256-GCM bound to table, column and row (04 §4.1). Owner: SV-Server · Task: T-051."""

from __future__ import annotations

import uuid

import pytest
from ogk_server.application.ports import EncryptedColumn, FieldDecryptError
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import Base

KEY = bytes(range(32))
ROW_1 = uuid.UUID("00000000-0000-4000-8000-000000000001")
ROW_2 = uuid.UUID("00000000-0000-4000-8000-000000000002")


@pytest.fixture
def cipher() -> AesGcmFieldCipher:
    return AesGcmFieldCipher(KEY)


def test_f5_field_round_trip(cipher: AesGcmFieldCipher) -> None:
    stored = cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, ROW_1, "Bình")
    assert stored != "Bình"
    assert cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, ROW_1, stored) == "Bình"


def test_f5_field_matches_the_documented_aad(cipher: AesGcmFieldCipher) -> None:
    """Same AAD as the migration's copy of the format: ``table:column:row_id``, lowercase UUID."""
    from ogk_core.crypto.field_aead import unseal

    stored = cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, ROW_1, "Mẹ")
    aad = b"parent:account_name_enc:00000000-0000-4000-8000-000000000001"
    assert unseal(KEY, aad, stored) == "Mẹ".encode()


def test_f5_ciphertext_cannot_move_rows(cipher: AesGcmFieldCipher) -> None:
    stored = cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, ROW_1, "Bình")
    with pytest.raises(FieldDecryptError):
        cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, ROW_2, stored)  # another row
    with pytest.raises(FieldDecryptError):
        cipher.decrypt(EncryptedColumn.CHILD_BIRTH_YEAR, ROW_1, stored)  # another column


def test_f5_tampered_or_foreign_value_is_refused(cipher: AesGcmFieldCipher) -> None:
    for stored in ("Mẹ", "", "AAAA", AesGcmFieldCipher(bytes(32)).encrypt(EncryptedColumn.PARENT_EMAIL, ROW_1, "x")):
        with pytest.raises(FieldDecryptError) as caught:
            cipher.decrypt(EncryptedColumn.PARENT_EMAIL, ROW_1, stored)
        assert caught.value.column is EncryptedColumn.PARENT_EMAIL


def test_f5_cipher_never_shows_secrets(cipher: AesGcmFieldCipher) -> None:
    stored = cipher.encrypt(EncryptedColumn.PARENT_EMAIL, ROW_1, "lan@example.test")
    with pytest.raises(FieldDecryptError) as caught:
        cipher.decrypt(EncryptedColumn.PARENT_EMAIL, ROW_2, stored)
    message = str(caught.value)
    assert message == "cannot decrypt parent:email_enc"
    assert str(ROW_2) not in message and stored not in message and "lan@" not in message
    assert caught.value.__cause__ is None
    assert KEY.hex() not in repr(cipher) and str(KEY) not in repr(cipher)
    assert repr(cipher) == "AesGcmFieldCipher(<key hidden>)"


def test_f5_cipher_needs_a_32_byte_key() -> None:
    with pytest.raises(ValueError, match="32"):
        AesGcmFieldCipher(b"k" * 16)


def test_f5_encrypted_columns_are_table_colon_column() -> None:
    for column in EncryptedColumn:
        table, _, name = column.value.partition(":")
        assert name.endswith("_enc") and name in Base.metadata.tables[table].c  # a real column of the models
