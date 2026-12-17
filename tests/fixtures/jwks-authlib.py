"""Second reference for the Nimbus JWKS cases: authlib's verdict on each token.

Run: uv run --with authlib python tests/fixtures/jwks-authlib.py tests/fixtures/jwks-nimbus.json > tests/fixtures/jwks-authlib.json
authlib picks the key by kid (or the only key) and does not filter by use / alg,
so it may accept tokens Nimbus rejects; the tests report the agreement count.
"""
import json, sys, warnings
warnings.simplefilter("ignore")
import authlib
from authlib.jose import JsonWebKey, jwt

gold = json.load(open(sys.argv[1]))
keys = JsonWebKey.import_key_set(gold["jwks"])
out = []
for case in gold["cases"]:
    try:
        claims = jwt.decode(case["token"], keys)
        claims.validate(now=gold["now"])
        verdict = "ok"
    except Exception as e:
        verdict = "reject"
    out.append({"name": case["name"], "expect": verdict})

json.dump({"generator": "authlib " + authlib.__version__ + " jwt.decode, JsonWebKey.import_key_set",
           "cases": out}, sys.stdout, indent=1)
sys.stdout.write("\n")
