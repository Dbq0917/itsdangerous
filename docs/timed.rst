.. module:: itsdangerous.timed

Signing With Timestamps
=======================

If you want to expire signatures you can use the
:class:`TimestampSigner` class which adds timestamp information and
signs it. On unsigning you can validate that the timestamp is not older
than a given age.

.. code-block:: python

    from itsdangerous import TimestampSigner
    s = TimestampSigner('secret-key')
    string = s.sign('foo')

.. code-block:: python

    s.unsign(string, max_age=5)
    Traceback (most recent call last):
      ...
    itsdangerous.exc.SignatureExpired: Signature age 15 > 5 seconds

Timestamped tokens are always rejected after 30 days, even if
``max_age`` is not given or is larger. Timestamps up to one second in
the future are accepted to account for clock skew between hosts.

When the timestamp has sub-second precision it is encoded together with
the signed value, so expiration does not depend on which fraction of a
second the token was issued in.

.. autoclass:: TimestampSigner
    :members:

.. autoclass:: TimedSerializer
    :members:
