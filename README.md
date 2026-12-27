# cl-stack-oauth2

OAuth2 + OIDC token flows for [`cl-stack-http`](https://github.com/egao1980/cl-stack-http) —
analogue of `requests-oauthlib` / Authlib client helpers.

Package: `cl-stack-oauth2` (nick `stack-oauth2`). **OCI: 0.4.2.**

Implements the cl-stack-http CLOS auth protocol (`prepare-auth` /
`handle-auth-response`): pass `oauth2-auth` as `:auth` for bearer get → refresh →
401 retry.

JWT create/verify → [`cl-stack-jwt`](https://github.com/egao1980/cl-stack-jwt)
(jose), not here.

## Install

```lisp
(cl-repo:load-system "cl-stack-http" :version "0.1.6")
(cl-repo:load-system "cl-stack-oauth2" :version "0.4.0")
```

OCI: `ghcr.io/egao1980/cl-systems/cl-stack-oauth2:0.4.2`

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

Discovery, JWKS (fetched, cached, keys chosen by `kid` / `alg` / `use`), and ID-token validation via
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
- JWKS: `make-jwks-cache :uri` fetches the set over cl-stack-http (https, or http
  on loopback) on first use, again after `:max-age` (300 s), and once for an
  unknown `kid`, at most every `:min-refresh` (30 s). A fetched set replaces the
  old one. Caps: `:max-bytes` (50 KiB, read no further) and `:max-keys` (100) →
  `oidc-jwks-error`. A failed refresh while keys are cached offers the
  `use-cached-keys` restart.
- Key choice (as Nimbus' `JWKMatcher`): the token's `kid` (no `kid`: every key
  that fits, tried in order); the JWK's `kty` / `crv` must be the one the token's
  `alg` needs (RS256 / PS256 → RSA, ES256 → EC P-256, EdDSA → OKP Ed25519), `use`
  absent or `sig`, `key_ops` absent or with `verify`, `alg` absent or equal.
  JWKs become keys with `crypto-protocol:jwk-public-key`; ones that do not import
  are skipped. HS256/384/512 never take a JWK: only octets put with
  `jwks-cache-put`, or `:key`. `jwks-cache-select` shows the choice.
  Cross-checked against Nimbus JOSE+JWT 10.6 (15 of 15) and authlib (12 of 15:
  authlib ignores `alg` on the key and needs a `kid` with several keys).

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

(defvar *jwks* (stack-oauth2:make-jwks-cache :uri (stack-oauth2:oidc-jwks-uri *disc*)))
(stack-oauth2:validate-id-token id-token
 :jwks *jwks* :algorithms '("RS256" "ES256")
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

- **0.4.2**: a JWKS is read with buffer-protocol's `read-stream-octets`, which
  grows with the document (#28); state and nonce go to `constant-time-equal` as
  strings (#29). No API change.
- **0.4.0** (2026-12-17): ID tokens verify against a JWKS (#15): JWKs imported
  with crypto-protocol 0.11.0 `jwk-public-key`; keys chosen by `kid`, checked
  against the token's `alg` (`kty` / `crv`, `use`, `key_ops`, `alg`); fetch over
  cl-stack-http with size and key-count caps; cache with `:max-age` and a
  rate-limited refresh on an unknown `kid`. New: `jwks-cache-select`,
  `oidc-jwks-error`, restart `use-cached-keys`, `make-jwks-cache` keys `:max-age`
  `:min-refresh` `:max-keys` `:max-bytes`. Changed: `fetch-jwks` replaces the
  cached set and refuses a non-https URI off loopback; a `:key` whose type does
  not fit the token's `alg` is refused before verification.

- **0.3.0** (2026-12-17): cl-stack-jwt 0.4.0 (leeway / `:now` pass through, typed
  causes); ID-token required claims, issuer / audience required, `azp`, `:auth` /
  `:discovery`; discovery issuer + https checks; fresh `state` / nonce / PKCE S256
  per authorization request, `oauth2-exchange-code! :state`; `expires_in` absent or
  a string; per-auth lock around fetch / refresh; `oauth2-error-cause`.

## License

MIT
