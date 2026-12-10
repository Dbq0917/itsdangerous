from datetime import datetime
from datetime import timedelta
from datetime import timezone
from functools import partial

import pytest
from freezegun import freeze_time

from itsdangerous.exc import BadTimeSignature
from itsdangerous.exc import SignatureExpired
from itsdangerous.signer import Signer
from itsdangerous.timed import TimedSerializer
from itsdangerous.timed import TimestampSigner
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_signer import TestSigner


class FreezeMixin:
    @pytest.fixture()
    def ts(self):
        return datetime(2011, 6, 24, 0, 9, 5, tzinfo=timezone.utc)

    @pytest.fixture(autouse=True)
    def freeze(self, ts):
        with freeze_time(ts) as ft:
            yield ft


def test_max_age_boundary_is_precise():
    signer = TimestampSigner("secret-key")
    sign_time = datetime(2011, 6, 24, 0, 9, 5, 100000, tzinfo=timezone.utc)

    with freeze_time(sign_time):
        signed = signer.sign("value")

    with freeze_time(sign_time + timedelta(seconds=60)):
        assert signer.unsign(signed, max_age=60) == b"value"

    with freeze_time(sign_time + timedelta(seconds=60, microseconds=1)):
        with pytest.raises(SignatureExpired):
            signer.unsign(signed, max_age=60)


def test_fractional_signature_time_has_consistent_age():
    signer = TimestampSigner("secret-key")
    base = datetime(2011, 6, 24, 0, 9, 5, tzinfo=timezone.utc)

    with freeze_time(base + timedelta(microseconds=100000)):
        early = signer.sign("early")

    with freeze_time(base + timedelta(microseconds=900000)):
        late = signer.sign("late")

    with freeze_time(base + timedelta(seconds=60, microseconds=600000)):
        with pytest.raises(SignatureExpired):
            signer.unsign(early, max_age=60)

    with freeze_time(base + timedelta(seconds=61, microseconds=400000)):
        with pytest.raises(SignatureExpired):
            signer.unsign(late, max_age=60)


def test_small_future_clock_skew_is_accepted():
    class FastSigner(TimestampSigner):
        def get_timestamp(self):
            return super().get_timestamp() + 1

    signing_signer = FastSigner("secret-key")
    verifying_signer = TimestampSigner("secret-key")
    now = datetime(2011, 6, 24, 0, 9, 5, tzinfo=timezone.utc)

    with freeze_time(now):
        signed = signing_signer.sign("value")
        assert verifying_signer.unsign(signed, max_age=60) == b"value"

    with freeze_time(now - timedelta(seconds=2)):
        with pytest.raises(SignatureExpired):
            verifying_signer.unsign(signed, max_age=60)


def test_tokens_older_than_30_days_are_always_rejected():
    signer = TimestampSigner("secret-key")
    now = datetime(2011, 6, 24, 0, 9, 5, tzinfo=timezone.utc)

    with freeze_time(now):
        signed = signer.sign("value")

    with freeze_time(now + timedelta(days=29)):
        assert signer.unsign(signed) == b"value"

    with freeze_time(now + timedelta(days=30, seconds=1)):
        with pytest.raises(SignatureExpired):
            signer.unsign(signed)

    with freeze_time(now + timedelta(days=40)):
        with pytest.raises(SignatureExpired):
            signer.unsign(signed, max_age=60 * 24 * 60 * 60)


class TestTimestampSigner(FreezeMixin, TestSigner):
    @pytest.fixture()
    def signer_factory(self):
        return partial(TimestampSigner, secret_key="secret-key")

    def test_max_age(self, signer, ts, freeze):
        signed = signer.sign("value")
        freeze.tick()
        assert signer.unsign(signed, max_age=10) == b"value"
        freeze.tick(timedelta(seconds=10))

        with pytest.raises(SignatureExpired) as exc_info:
            signer.unsign(signed, max_age=10)

        assert exc_info.value.date_signed == ts

    def test_return_timestamp(self, signer, ts):
        signed = signer.sign("value")
        assert signer.unsign(signed, return_timestamp=True) == (b"value", ts)

    def test_timestamp_missing(self, signer):
        other = Signer("secret-key")
        signed = other.sign("value")

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "missing" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_malformed_timestamp(self, signer):
        other = Signer("secret-key")
        signed = other.sign(b"value.____________")

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "Malformed" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_malformed_future_timestamp(self, signer):
        signed = b"value.TgPVoaGhoQ.AGBfQ6G6cr07byTRt0zAdPljHOY"

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "Malformed" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_future_age(self, signer):
        signed = signer.sign("value")

        with freeze_time("1971-05-31"):
            with pytest.raises(SignatureExpired) as exc_info:
                signer.unsign(signed, max_age=10)

        assert isinstance(exc_info.value.date_signed, datetime)

    def test_sig_error_date_signed(self, signer):
        signed = signer.sign("my string").replace(b"my", b"other", 1)

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert isinstance(exc_info.value.date_signed, datetime)


class TestTimedSerializer(FreezeMixin, TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(TimedSerializer, secret_key="secret_key")

    def test_max_age(self, serializer, value, ts, freeze):
        signed = serializer.dumps(value)
        freeze.tick()
        assert serializer.loads(signed, max_age=10) == value
        freeze.tick(timedelta(seconds=10))

        with pytest.raises(SignatureExpired) as exc_info:
            serializer.loads(signed, max_age=10)

        assert exc_info.value.date_signed == ts
        assert serializer.load_payload(exc_info.value.payload) == value

    def test_return_payload(self, serializer, value, ts):
        signed = serializer.dumps(value)
        assert serializer.loads(signed, return_timestamp=True) == (value, ts)
