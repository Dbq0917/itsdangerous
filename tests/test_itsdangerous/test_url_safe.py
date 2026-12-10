import zlib
from functools import partial

import pytest

from itsdangerous.encoding import base64_encode
from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.url_safe import URLSafeTimedSerializer
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_timed import TestTimedSerializer


class TestURLSafeSerializer(TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeSerializer, secret_key="secret-key")

    @pytest.fixture(params=({"id": 42}, pytest.param("a" * 1000, id="zlib")))
    def value(self, request):
        return request.param


class TestURLSafeTimedSerializer(TestURLSafeSerializer, TestTimedSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeTimedSerializer, secret_key="secret-key")


def test_compressed_payload_has_no_empty_segment():
    serializer = URLSafeTimedSerializer("secret-key")
    value = {
        "user_id": 42,
        "roles": [f"permission-{i:02d}" for i in range(10)],
    }
    token = serializer.dumps(value)
    parts = token.split(".")

    assert not token.startswith(".")
    assert len(parts) == 3
    assert all(parts)
    assert serializer.loads(token) == value


def test_legacy_compressed_token_still_loads():
    serializer = URLSafeSerializer("secret-key")
    value = {"roles": ["a" * 100] * 10}
    json = serializer.serializer.dumps(value).encode("utf-8")
    payload = b"." + base64_encode(zlib.compress(json))
    token = serializer.make_signer().sign(payload)

    assert serializer.loads(token) == value
