"""Reference outcomes for ID-token claim checks (OIDC Core 3.1.3.7) from authlib.

Run: uv run --with authlib python tests/fixtures/id-token-parity.py > tests/fixtures/id-token-parity.json
Each case: claims (relative times resolved against NOW), expected "ok" or the failing claim.
"""
import json, sys, warnings
warnings.simplefilter("ignore")
from authlib.jose import jwt
from authlib.oidc.core import CodeIDToken

NOW = 1_800_000_000
KEY = b"secret-key-123456789012345678901234"
ISS, CID, NONCE = "https://idp.example", "app", "n1"

def base(**over):
    c = {"iss": ISS, "aud": CID, "sub": "user", "nonce": NONCE,
         "iat": NOW - 10, "exp": NOW + 3600}
    for k, v in over.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return c

CASES = {
    "ok": base(),
    "exp-in-leeway": base(exp=NOW - 30),
    "expired": base(exp=NOW - 100),
    "no-exp": base(exp=None),
    "no-iat": base(iat=None),
    "no-sub": base(sub=None),
    "no-iss": base(iss=None),
    "wrong-iss": base(iss="https://other.example"),
    "wrong-aud": base(aud="other"),
    "multi-aud-azp": base(aud=[CID, "other"], azp=CID),
    "multi-aud-no-azp": base(aud=[CID, "other"]),
    "azp-other": base(azp="other"),
    "wrong-nonce": base(nonce="n2"),
    "nbf-future": base(nbf=NOW + 600),
}

out = []
for name, claims in CASES.items():
    tok = jwt.encode({"alg": "HS256"}, claims, KEY)
    try:
        c = jwt.decode(tok, KEY, claims_cls=CodeIDToken,
                       claims_options={"iss": {"essential": True, "value": ISS},
                                       "aud": {"essential": True, "value": CID}},
                       claims_params={"nonce": NONCE, "client_id": CID})
        c.validate(now=NOW, leeway=60)
        expect = "ok"
    except Exception as e:  # authlib / joserfc claim errors carry the claim name
        expect = (getattr(e, "claim_name", None) or getattr(e, "claim", None)
                  or (e.args[0] if e.args and isinstance(e.args[0], str) else type(e).__name__))
    out.append({"name": name, "claims": claims, "expect": expect})

json.dump({"generator": "authlib CodeIDToken", "now": NOW, "leeway": 60,
           "issuer": ISS, "client_id": CID, "nonce": NONCE, "cases": out},
          sys.stdout, indent=1)
sys.stdout.write("\n")
