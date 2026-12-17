# cl-stack-oauth2

OAuth2 + OIDC token flows for [`cl-stack-http`](https://github.com/egao1980/cl-stack-http) —
analogue of `requests-oauthlib` / Authlib client helpers.

Package: `cl-stack-oauth2` (nick `stack-oauth2`). **OCI: 0.3.0.**

Implements the cl-stack-http CLOS auth protocol (`prepare-auth` /
`handle-auth-response`): pass `oauth2-auth` as `:auth` for bearer get → refresh →
401 retry.

JWT create/verify → [`cl-stack-jwt`](https://github.com/egao1980/cl-stack-jwt)
(jose), not here.

## Install

```lisp
(cl-repo:load-system "cl-stack-http" :version "0.1.6")
(cl-repo:load-system "cl-stack-oauth2" :version "0.3.0")
```

OCI: `ghcr.io/egao1980/cl-systems/cl-stack-oauth2:0.3.0`

Requires `cl-stack-http` **≥ 0.1.1** (CLOS auth protocol).

## Scopes

RFC 6749 §3.3: space-delimited strings. API accepts **string or list**; stored
normalized.

```lisp
(make-oauth2-auth :scope '("openid" "profile" "api.read"))
;; ≡ :scope "openid profile api.read"

(normalize-scope "  a   b ") ; => "a b"
(parse-scope "a b")          ; => ("a" "b")
(scope-subset-p "a" "a b c") ; => T

;; Token response `scope` → oauth2-granted-scope
```

## Grants

| Grant | Keys |
|-------|------|
| `:client-credentials` | `:client-id` / `:client-secret`, optional `:scope` `:audience` `:resource` |
| `:password` | `:username` `:password` + client |
| `:refresh-token` | `:refresh-token`; optional narrower `:scope` |
| `:authorization-code` | `:code` `:redirect-uri`; PKCE `:code-verifier` |

`:client-auth` — `:basic` (default) | `:body` (`client_secret_post`) | `:none`

`:resource` — RFC 8707 (string or list; repeated query/form fields).

Also: `oauth2-authorization-uri`, `oauth2-exchange-code!`, `oauth2-revoke!`
(RFC 7009), custom `:get-token-fn` / `:refresh-fn`.

## OIDC

Discovery, JWKS (`kid` cache), and ID-token validation via
[`cl-stack-jwt`](https://github.com/egao1980/cl-stack-jwt) ≥ 0.4.0. Default `alg`
allowlist is `("RS256")`. SCIM is not implemented.

- `fetch-oidc-discovery` checks the document's `issuer` equals the one asked for
  (OIDC Discovery 4.3) and that endpoints are https (http only for a loopback
  issuer); else `oidc-error`.
- `oidc-authorization-url` sends a fresh `nonce` (and `state`, PKCE S256) per call
  and stores them on the auth object.
- `validate-id-token` needs an issuer and an audience: `:issuer` / `:audience`, or
  `:discovery` / `:auth` (client-id; also the stored nonce). It requires `iss`,
  `sub`, `aud`, `exp`, `iat`; several audiences need `azp` = client-id.
  Signature, `exp`, `nbf` go through `cl-stack-jwt:decode` with `:leeway`
  (default 60 s) and `:now` (Unix seconds). Claim failures signal
  `oidc-claim-error` (`oidc-error-claim`), others `oidc-id-token-error`; the
  cl-stack-jwt condition is `oauth2-error-cause`.
- A JWK JSON object cannot be turned into a key yet
  ([crypto-protocol#37](https://github.com/egao1980/crypto-protocol/issues/37)):
  pass `:key`, or put key objects in the JWKS cache.

```lisp
(defvar *disc*
  (stack-oauth2:fetch-oidc-discovery "https://idp.example"))

(defvar *auth*
  (stack-oauth2:make-oidc-auth
   :client-id "cid" :redirect-uri "https://app/cb"
   :scope "profile"))
(stack-oauth2:apply-oidc-discovery! *auth* *disc*)
(stack-oauth2:oidc-authorization-url *auth*)
;; → scope includes openid; state, nonce, PKCE verifier stored on AUTH

(stack-oauth2:validate-id-token id-token
 :key *idp-public-key*
 :auth *auth* :discovery *disc*)
```

`oidc-client-credentials!` is a thin wrapper around the existing
client-credentials grant. Token responses may populate `oauth2-id-token`.

## Quick start

```lisp
(defvar *auth*
  (stack-oauth2:make-oauth2-auth
   :token-url "https://as.example/oauth/token"
   :client-id "cid" :client-secret "sec"
   :scope '("api.read" "api.write")
   :grant :client-credentials))

(stack-http:get "https://api.example/v1/me" :auth *auth*)
;; one auth object may be shared by threads: refresh runs once under its lock
```

### Auth code + PKCE

```lisp
(defvar *auth*
  (stack-oauth2:make-oauth2-auth
   :authorize-url "https://as.example/authorize"
   :token-url "https://as.example/token"
   :client-id "cid"
   :redirect-uri "https://app/cb"
   :scope "openid profile"))

(stack-oauth2:oauth2-authorization-uri *auth*)
;; fresh state + PKCE S256 per call (:pkce nil to omit; plain is refused)
;; redirect user → callback with ?code=&state=
(stack-oauth2:oauth2-exchange-code! *auth* :code code :state state)
;; state compared in constant time with the stored one, then cleared;
;; wrong or missing state → oauth2-error, no request sent
```

## Publish

Source-only OCI publish from this repo: `publish-checkout.yml` (version from the `.asd`).

## Changes

- **0.3.0** (2026-12-17): cl-stack-jwt 0.4.0 (leeway / `:now` pass through, typed
  causes); ID-token required claims, issuer / audience required, `azp`, `:auth` /
  `:discovery`; discovery issuer + https checks; fresh `state` / nonce / PKCE S256
  per authorization request, `oauth2-exchange-code! :state`; `expires_in` absent or
  a string; per-auth lock around fetch / refresh; `oauth2-error-cause`.

## License

MIT
