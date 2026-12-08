import jwt


def bad_no_sig(token, key):
    # ruleid: scp.python.jwt.signature-verification-disabled
    return jwt.decode(token, key, options={"verify_signature": False})


def bad_unverified_claims(token):
    # ruleid: scp.python.jwt.signature-verification-disabled
    return jwt.get_unverified_claims(token)


def bad_no_exp(token, key):
    # ruleid: scp.python.jwt.expiry-not-checked
    return jwt.decode(token, key, algorithms=["RS256"], options={"verify_exp": False})


def bad_no_aud(token, key):
    # ruleid: scp.python.jwt.audience-not-checked
    return jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})


def ok_verified(token, key):
    # ok: scp.python.jwt.signature-verification-disabled
    # ok: scp.python.jwt.expiry-not-checked
    # ok: scp.python.jwt.audience-not-checked
    return jwt.decode(token, key, algorithms=["RS256"], audience="broker-api")
