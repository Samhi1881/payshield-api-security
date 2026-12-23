import jwt

from app.security import create_token, read_token


def test_bearer_token_is_standard_hs256_jwt_with_required_claims():
    token = create_token(123)
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(
        token, options={"verify_signature": False, "verify_exp": False,
                        "verify_aud": False, "verify_iss": False}
    )
    assert header["alg"] == "HS256"
    assert claims["sub"] == "123"
    assert claims["iss"] == "payshield-api"
    assert claims["aud"] == "payshield-client"
    assert claims["jti"]
    assert read_token(token)["sub"] == 123


def test_jwt_tampering_is_rejected():
    token = create_token(123)
    altered = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert read_token(altered) is None
