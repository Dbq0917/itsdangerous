from __future__ import annotations

import collections.abc as cabc
import time
import typing as t
from datetime import datetime
from datetime import timezone

from .encoding import base64_decode
from .encoding import base64_encode
from .encoding import bytes_to_int
from .encoding import int_to_bytes
from .encoding import want_bytes
from .exc import BadSignature
from .exc import BadTimeSignature
from .exc import SignatureExpired
from .serializer import _TSerialized
from .serializer import Serializer
from .signer import Signer

_US_PER_SECOND = 1_000_000
_TIMESTAMP_VERSION = 1
_TIMESTAMP_VERSION_SIZE = 8

#: The hard limit for how old a timestamped token may be, in seconds.
DEFAULT_MAX_AGE = 30 * 24 * 60 * 60


def _encode_timestamp(ts_us: int) -> bytes:
    seconds, microseconds = divmod(ts_us, _US_PER_SECOND)

    if microseconds == 0:
        return base64_encode(int_to_bytes(seconds))

    return base64_encode(
        bytes([_TIMESTAMP_VERSION]) + ts_us.to_bytes(_TIMESTAMP_VERSION_SIZE, "big")
    )


def _decode_timestamp(ts_bytes: bytes) -> tuple[float, int]:
    raw = base64_decode(ts_bytes)

    if len(raw) == _TIMESTAMP_VERSION_SIZE + 1 and raw[0] == _TIMESTAMP_VERSION:
        ts_us = int.from_bytes(raw[1:], "big")
    else:
        # Older tokens store whole seconds.
        ts_us = bytes_to_int(raw) * _US_PER_SECOND

    return ts_us / _US_PER_SECOND, ts_us


def _format_age(age: float) -> str:
    if age.is_integer():
        return str(int(age))

    return f"{age:.6f}".rstrip("0").rstrip(".")


class TimestampSigner(Signer):
    """Works like the regular :class:`.Signer` but also records the time
    of the signing and can be used to expire signatures. The
    :meth:`unsign` method can raise :exc:`.SignatureExpired` if the
    unsigning failed because the signature is expired.
    """

    #: Timestamped tokens are never accepted when they are older than
    #: this many seconds, even if no ``max_age`` is given.
    default_max_age: int | None = DEFAULT_MAX_AGE

    #: How many seconds a timestamp may be in the future to account for
    #: clock skew between signing and verifying machines.
    max_clock_skew: float = 1.0

    def get_timestamp(self) -> int:
        """Returns the current timestamp. The function must return an
        integer.
        """
        return int(time.time())

    def _get_timestamp_us(self) -> int:
        now = time.time()
        whole = self.get_timestamp()

        if whole == int(now):
            return int(now * _US_PER_SECOND)

        # A custom ``get_timestamp`` implementation returned a value
        # that is not the current whole second. Treat it as an exact
        # number of seconds.
        return whole * _US_PER_SECOND

    def timestamp_to_datetime(self, ts: int) -> datetime:
        """Convert the timestamp from :meth:`get_timestamp` into an
        aware :class`datetime.datetime` in UTC.

        .. versionchanged:: 2.0
            The timestamp is returned as a timezone-aware ``datetime``
            in UTC rather than a naive ``datetime`` assumed to be UTC.
        """
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    def _timestamp_to_datetime_us(self, ts_us: int) -> datetime:
        return datetime.fromtimestamp(ts_us / _US_PER_SECOND, tz=timezone.utc)

    def sign(self, value: str | bytes) -> bytes:
        """Signs the given string and also attaches time information."""
        value = want_bytes(value)
        timestamp = _encode_timestamp(self._get_timestamp_us())
        sep = want_bytes(self.sep)
        value = value + sep + timestamp
        return value + sep + self.get_signature(value)

    # Ignore overlapping signatures check, return_timestamp is the only
    # parameter that affects the return type.

    @t.overload
    def unsign(  # pyright: ignore
        self,
        signed_value: str | bytes,
        max_age: int | None = None,
        return_timestamp: t.Literal[False] = False,
    ) -> bytes: ...

    @t.overload
    def unsign(
        self,
        signed_value: str | bytes,
        max_age: int | None = None,
        return_timestamp: t.Literal[True] = True,
    ) -> tuple[bytes, datetime]: ...

    def unsign(
        self,
        signed_value: str | bytes,
        max_age: int | None = None,
        return_timestamp: bool = False,
    ) -> tuple[bytes, datetime] | bytes:
        """Works like the regular :meth:`.Signer.unsign` but can also
        validate the time. See the base docstring of the class for
        the general behavior. If ``return_timestamp`` is ``True`` the
        timestamp of the signature will be returned as an aware
        :class:`datetime.datetime` object in UTC.

        If ``max_age`` is not given, :attr:`default_max_age` is used.
        A token is never accepted past the default hard limit, even if
        a larger ``max_age`` is given.

        .. versionchanged:: 2.0
            The timestamp is returned as a timezone-aware ``datetime``
            in UTC rather than a naive ``datetime`` assumed to be UTC.
        """
        try:
            result = super().unsign(signed_value)
            sig_error = None
        except BadSignature as e:
            sig_error = e
            result = e.payload or b""

        sep = want_bytes(self.sep)

        # If there is no timestamp in the result there is something
        # seriously wrong. In case there was a signature error, we raise
        # that one directly, otherwise we have a weird situation in
        # which we shouldn't have come except someone uses a time-based
        # serializer on non-timestamp data, so catch that.
        if sep not in result:
            if sig_error:
                raise sig_error

            raise BadTimeSignature("timestamp missing", payload=result)

        value, ts_bytes = result.rsplit(sep, 1)
        ts_us: int | None = None
        ts_dt: datetime | None = None

        try:
            _, ts_us = _decode_timestamp(ts_bytes)
        except Exception:
            pass

        # Signature is *not* okay. Raise a proper error now that we have
        # split the value and the timestamp.
        if sig_error is not None:
            if ts_us is not None:
                try:
                    ts_dt = self._timestamp_to_datetime_us(ts_us)
                except (ValueError, OSError, OverflowError) as exc:
                    # Windows raises OSError
                    # 32-bit raises OverflowError
                    raise BadTimeSignature(
                        "Malformed timestamp", payload=value
                    ) from exc

            raise BadTimeSignature(str(sig_error), payload=value, date_signed=ts_dt)

        # Signature was okay but the timestamp is actually not there or
        # malformed. Should not happen, but we handle it anyway.
        if ts_us is None:
            raise BadTimeSignature("Malformed timestamp", payload=value)

        effective_max_age: int | None
        hard_max_age = self.default_max_age

        if hard_max_age is None:
            effective_max_age = max_age
        elif max_age is None:
            effective_max_age = hard_max_age
        else:
            effective_max_age = min(max_age, hard_max_age)

        # Check timestamp is not older than max_age.
        if effective_max_age is not None:
            age = (self._get_timestamp_us() - ts_us) / _US_PER_SECOND
            age_str = _format_age(age)

            if age > effective_max_age:
                raise SignatureExpired(
                    f"Signature age {age_str} > {effective_max_age} seconds",
                    payload=value,
                    date_signed=self._timestamp_to_datetime_us(ts_us),
                )

            if age < -self.max_clock_skew:
                raise SignatureExpired(
                    f"Signature age {age_str} < 0 seconds",
                    payload=value,
                    date_signed=self._timestamp_to_datetime_us(ts_us),
                )

        if return_timestamp:
            return value, self._timestamp_to_datetime_us(ts_us)

        return value

    def validate(self, signed_value: str | bytes, max_age: int | None = None) -> bool:
        """Only validates the given signed value. Returns ``True`` if
        the signature exists and is valid."""
        try:
            self.unsign(signed_value, max_age=max_age)
            return True
        except BadSignature:
            return False


class TimedSerializer(Serializer[_TSerialized]):
    """Uses :class:`TimestampSigner` instead of the default
    :class:`.Signer`.
    """

    default_signer: type[TimestampSigner] = TimestampSigner  # pyright: ignore

    def iter_unsigners(
        self, salt: str | bytes | None = None
    ) -> cabc.Iterator[TimestampSigner]:
        return t.cast("cabc.Iterator[TimestampSigner]", super().iter_unsigners(salt))

    # TODO: Signature is incompatible because parameters were added
    #  before salt.

    def loads(  # type: ignore[override]
        self,
        s: str | bytes,
        max_age: int | None = None,
        return_timestamp: bool = False,
        salt: str | bytes | None = None,
    ) -> t.Any:
        """Reverse of :meth:`dumps`, raises :exc:`.BadSignature` if the
        signature validation fails. If a ``max_age`` is provided it will
        ensure the signature is not older than that time in seconds. In
        case the signature is outdated, :exc:`.SignatureExpired` is
        raised. All arguments are forwarded to the signer's
        :meth:`~TimestampSigner.unsign` method. If ``max_age`` is not
        provided, the signer's default maximum age still applies.
        """
        s = want_bytes(s)
        last_exception = None

        for signer in self.iter_unsigners(salt):
            try:
                base64d, timestamp = signer.unsign(
                    s, max_age=max_age, return_timestamp=True
                )
                payload = self.load_payload(base64d)

                if return_timestamp:
                    return payload, timestamp

                return payload
            except SignatureExpired:
                # The signature was unsigned successfully but was
                # expired. Do not try the next signer.
                raise
            except BadSignature as err:
                last_exception = err

        raise t.cast(BadSignature, last_exception)

    def loads_unsafe(  # type: ignore[override]
        self,
        s: str | bytes,
        max_age: int | None = None,
        salt: str | bytes | None = None,
    ) -> tuple[bool, t.Any]:
        return self._loads_unsafe_impl(s, salt, load_kwargs={"max_age": max_age})
