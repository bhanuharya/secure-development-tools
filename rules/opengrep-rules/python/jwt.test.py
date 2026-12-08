import jwt


def bad_no_sig(token, key):
    # ruleid: scp.python.jwt.signature-verification-disabled
    return jwt.decode(token, key, options={"verify_signature": False})


def bad_no_sig_with_algs(token, key):
    # ruleid: scp.python.jwt.signature-verification-disabled
    return jwt.decode(token, key, algorithms=["RS256"], options={"verify_signature": False})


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


def ok_issuer_lookup_then_verify(token):
    # ok: scp.python.jwt.signature-verification-disabled
    unverified = jwt.decode(token, options={"verify_signature": False})
    key = lookup_key(unverified["iss"])
    return jwt.decode(token, key, algorithms=["RS256"], audience="broker-api")


async def ok_async_issuer_lookup_then_verify(token):
    # ok: scp.python.jwt.signature-verification-disabled
    unverified = jwt.decode(token, options={"verify_signature": False})
    key = await async_lookup_key(unverified["iss"])
    return jwt.decode(token, key, algorithms=["RS256"])


def ok_unverified_claims_then_verify(token):
    # ok: scp.python.jwt.signature-verification-disabled
    unverified = jwt.get_unverified_claims(token)
    key = lookup_key(unverified["iss"])
    return jwt.decode(token, key, algorithms=["RS256"])


def ok_verify_first_then_decode(token, key):
    jwt.decode(token, key, algorithms=["RS256"])
    # ok: scp.python.jwt.signature-verification-disabled
    return jwt.decode(token, options={"verify_signature": False})


def ok_issuer_lookup_keyword_key(token):
    # ok: scp.python.jwt.signature-verification-disabled
    unverified = jwt.decode(token, options={"verify_signature": False})
    k = lookup_key(unverified["iss"])
    return jwt.decode(token, key=k, algorithms=["RS256"])
