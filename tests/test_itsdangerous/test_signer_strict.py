import hashlib

import pytest

from itsdangerous import BadSignature
from itsdangerous import Serializer
from itsdangerous import Signer
from itsdangerous import TimestampSigner
from itsdangerous import URLSafeSerializer
from itsdangerous.signer import HMACAlgorithm
from itsdangerous.signer import NoneAlgorithm

# Invisible/formatting characters that can be pasted onto the tail of a
# credential without being visible. Their UTF-8 bytes are outside the
# base64 alphabet and a lenient decoder used to discard them.
INVISIBLE_TAILS = [
    "\u200b",  # zero width space
    "\u200c",  # zero width non-joiner
    "\u200d",  # zero width joiner
    "\u200e",  # left-to-right mark
    "\u200f",  # right-to-left mark
    "\u2060",  # word joiner
    "\ufeff",  # zero width no-break space / byte order mark
    "\u00a0",  # no-break space
    "\u3000",  # ideographic space
]


EXTRA_TAIL_BYTES = [
    b" ",
    b"\t",
    b"\n",
    b"\r",
    b"!",
    b"?",
    b"#",
    b"@",
    b"$",
    b"A",
    b"0",
    b"-",
    b"_",
    b"=",
    b".",
    b"\x00",
]


class _ReverseAlgorithm:
    def get_signature(self, key, value):
        return (key + value)[::-1]


@pytest.fixture()
def signer():
    return Signer("secret-key")


@pytest.mark.parametrize("char", INVISIBLE_TAILS)
def test_invisible_trailing_character_is_rejected(signer, char):
    signed = signer.sign("revoked-credential")

    # The reported attack: an invisible character pasted onto the end
    # of a credential passed as text.
    forged_text = signed.decode("ascii") + char
    assert signer.validate(forged_text) is False

    with pytest.raises(BadSignature):
        signer.unsign(forged_text)

    # The same character appended as its UTF-8 bytes to a bytes token.
    forged_bytes = signed + char.encode("utf-8")
    assert signer.validate(forged_bytes) is False

    with pytest.raises(BadSignature):
        signer.unsign(forged_bytes)


@pytest.mark.parametrize("tail", EXTRA_TAIL_BYTES)
def test_any_extra_trailing_byte_is_rejected(signer, tail):
    signed = signer.sign("credential")
    forged = signed + tail

    assert signer.validate(forged) is False

    with pytest.raises(BadSignature):
        signer.unsign(forged)


def test_signature_segment_must_match_the_whole_string(signer):
    signed = signer.sign("credential")
    segment = signed.rsplit(b".", 1)[1]

    assert signer.verify_signature(b"credential", segment) is True

    # One extra character, even another valid base64 character or padding,
    # changes the complete signature segment and must fail.
    assert signer.verify_signature(b"credential", segment + b"A") is False
    assert signer.verify_signature(b"credential", segment + b"=") is False
    assert signer.verify_signature(b"credential", segment + "\u200b".encode()) is False

    # A missing or substituted character is rejected as well.
    assert signer.verify_signature(b"credential", segment[:-1]) is False
    assert signer.verify_signature(b"credential", b"A" + segment[1:]) is False


def test_revoked_credential_with_hidden_tail_does_not_verify():
    signer = Signer("production-key")
    revoked = signer.sign("credential-id:revoked-42")

    tampered = revoked + "\u200b".encode()

    assert signer.validate(tampered) is False

    with pytest.raises(BadSignature):
        signer.unsign(tampered)

    # The untouched credential is still a valid signature; revocation is
    # enforced separately by the revocation index.
    assert signer.unsign(revoked) == b"credential-id:revoked-42"


def test_known_legacy_signature_still_verifies():
    # Fixed vector from the documentation; it must keep verifying so
    # credentials issued by older releases are not false-rejected.
    signer = Signer("secret-key")
    assert signer.unsign(b"my string.wh6tMHxLgJqB6oY1uT73iMlyrOA") == b"my string"


def test_old_key_credentials_still_verify_after_key_rotation():
    old_signer = Signer(["old-secret-key"])
    legacy_token = old_signer.sign("legacy-credential")

    # The rotated deployment keeps the drained/old key in the list.
    rotated = Signer(["old-secret-key", "new-secret-key"])

    assert rotated.validate(legacy_token) is True
    assert rotated.unsign(legacy_token) == b"legacy-credential"

    new_token = rotated.sign("fresh-credential")
    assert rotated.unsign(new_token) == b"fresh-credential"


@pytest.mark.parametrize(
    "kwargs",
    (
        {"key_derivation": "concat"},
        {"key_derivation": "django-concat"},
        {"key_derivation": "hmac"},
        {"key_derivation": "none"},
        {"digest_method": hashlib.md5},
        {"algorithm": NoneAlgorithm()},
        {"algorithm": HMACAlgorithm()},
        {"algorithm": _ReverseAlgorithm()},
    ),
)
def test_all_supported_signing_schemes_stay_compatible(kwargs):
    signer = Signer("secret-key", **kwargs)
    token = signer.sign("credential")

    assert signer.unsign(token) == b"credential"
    assert signer.validate(token + "\u200b".encode()) is False


def test_timestamp_signer_rejects_hidden_tail():
    signer = TimestampSigner("secret-key")
    token = signer.sign("credential")

    assert signer.unsign(token) == b"credential"
    assert signer.validate(token + "\ufeff".encode()) is False

    with pytest.raises(BadSignature):
        signer.unsign(token + "\u200d".encode())


@pytest.mark.parametrize(
    "serializer_factory",
    (Serializer, URLSafeSerializer),
)
def test_serializers_reject_hidden_tail(serializer_factory):
    serializer = serializer_factory("secret-key")
    token = serializer.dumps({"credential": "revoked"})

    assert serializer.loads(token) == {"credential": "revoked"}

    with pytest.raises(BadSignature):
        serializer.loads(token + "\u200b")
