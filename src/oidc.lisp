(in-package #:cl-stack-oauth2)

;;; OpenID Connect Core 1.0 — discovery, JWKS, ID-token validation.
;;; SCIM is tier 2 and is not implemented here.

(define-condition oidc-error (oauth2-error) ())

(define-condition oidc-id-token-error (oidc-error) ())

(define-condition oidc-claim-error (oidc-id-token-error)
  ((claim :initarg :claim :reader oidc-error-claim :initform nil))
  (:report (lambda (c s)
             (format s "OIDC ID token claim ~A invalid~@[: ~A~]"
                     (or (oidc-error-claim c) "?")
                     (http-error-message c)))))

(defclass oidc-discovery ()
  ((issuer :initarg :issuer :accessor oidc-issuer :initform nil)
   (authorization-endpoint :initarg :authorization-endpoint
                           :accessor oidc-authorization-endpoint :initform nil)
   (token-endpoint :initarg :token-endpoint :accessor oidc-token-endpoint :initform nil)
   (jwks-uri :initarg :jwks-uri :accessor oidc-jwks-uri :initform nil)
   (userinfo-endpoint :initarg :userinfo-endpoint
                      :accessor oidc-userinfo-endpoint :initform nil)
   (end-session-endpoint :initarg :end-session-endpoint
                         :accessor oidc-end-session-endpoint :initform nil)
   (raw :initarg :raw :accessor oidc-discovery-raw :initform nil)))

(defun oidc-discovery-p (x)
  (typep x 'oidc-discovery))

(defun oidc-discovery-url (issuer)
  (format nil "~A/.well-known/openid-configuration"
          (string-right-trim '(#\/) (string issuer))))

(defun %decode-json-source (source)
  (cond
    ((hash-table-p source) source)
    ((and (listp source) (consp (first source))) source)
    ((or (stringp source)
         (and (vectorp source) (not (stringp source))))
     (cond
       ((and (find-package :json-protocol)
             (boundp (find-symbol "*JSON-BACKEND*" :json-protocol))
             (symbol-value (find-symbol "*JSON-BACKEND*" :json-protocol)))
        (json-protocol:decode source))
       (t (http:decode-json source))))
    (t (error 'oidc-error
              :message (format nil "cannot parse OIDC JSON from ~S" (type-of source))))))

(defun %json-vec->list (value)
  (cond
    ((and (vectorp value) (not (stringp value)))
     (coerce value 'list))
    ((listp value) value)
    (t value)))

(defun parse-oidc-discovery (source)
  "Parse a discovery document (JSON string, octets, or hash-table) → OIDC-DISCOVERY."
  (let ((obj (%decode-json-source source)))
    (make-instance 'oidc-discovery
                   :issuer (%json-get obj "issuer")
                   :authorization-endpoint (%json-get obj "authorization_endpoint")
                   :token-endpoint (%json-get obj "token_endpoint")
                   :jwks-uri (%json-get obj "jwks_uri")
                   :userinfo-endpoint (%json-get obj "userinfo_endpoint")
                   :end-session-endpoint (%json-get obj "end_session_endpoint")
                   :raw obj)))

(defun %oidc-http-get (url)
  (unless *http-backend*
    (setf *http-backend* (http:ensure-http-backend)))
  (let ((res (http:get url :force-binary t)))
    (unless (http:response-ok-p res)
      (error 'oidc-error
             :status (response-status res)
             :body (ignore-errors (http:response-text res))
             :message (format nil "OIDC HTTP ~A for ~A"
                              (response-status res) url)))
    (or (ignore-errors (http:response-json res))
        (http:response-text res))))

(defun %loopback-host-p (host)
  (and host
       (member (string-downcase (string-trim "[]" host))
               '("localhost" "127.0.0.1" "::1")
               :test #'string=)))

(defun %check-endpoint-url (url what issuer-loopback-http-p)
  "URL must be https, or http on a loopback host when the issuer is one."
  (when url
    (let* ((uri (ignore-errors (quri:uri url)))
           (scheme (and uri (quri:uri-scheme uri))))
      (unless (or (equalp scheme "https")
                  (and issuer-loopback-http-p
                       (equalp scheme "http")
                       (%loopback-host-p (quri:uri-host uri))))
        (error 'oidc-error
               :message (format nil "OIDC discovery ~A ~S is not https" what url))))))

(defun %check-discovery (discovery issuer)
  "OIDC Discovery 4.3: `issuer` equals the requested ISSUER exactly; endpoints https."
  (let ((got (oidc-issuer discovery))
        (want (string issuer)))
    (unless (and (stringp got) (string= got want))
      (error 'oidc-error
             :message (format nil "OIDC discovery issuer ~S does not match ~S" got want)))
    (let* ((uri (ignore-errors (quri:uri want)))
           (loopback-http (and uri (equalp (quri:uri-scheme uri) "http")
                               (%loopback-host-p (quri:uri-host uri)))))
      (%check-endpoint-url want "issuer" loopback-http)
      (%check-endpoint-url (oidc-authorization-endpoint discovery) "authorization_endpoint"
                           loopback-http)
      (%check-endpoint-url (oidc-token-endpoint discovery) "token_endpoint" loopback-http)
      (%check-endpoint-url (oidc-jwks-uri discovery) "jwks_uri" loopback-http)
      (%check-endpoint-url (oidc-userinfo-endpoint discovery) "userinfo_endpoint" loopback-http)
      (%check-endpoint-url (oidc-end-session-endpoint discovery) "end_session_endpoint"
                           loopback-http))
    discovery))

(defun fetch-oidc-discovery (issuer &key http)
  "GET {issuer}/.well-known/openid-configuration. HTTP is (lambda (url) json-or-string).
   The document's `issuer` must equal ISSUER exactly (OIDC Discovery 4.3) and its
   endpoints must be https (http only for a loopback issuer); else OIDC-ERROR."
  (let* ((url (oidc-discovery-url issuer))
         (body (funcall (or http #'%oidc-http-get) url)))
    (%check-discovery (parse-oidc-discovery body) issuer)))

(defun apply-oidc-discovery! (auth discovery)
  "Copy authorization/token URLs from DISCOVERY onto AUTH."
  (when (oidc-authorization-endpoint discovery)
    (setf (oauth2-authorize-url auth) (oidc-authorization-endpoint discovery)))
  (when (oidc-token-endpoint discovery)
    (setf (oauth2-token-url auth) (oidc-token-endpoint discovery)))
  auth)

(defclass jwks-cache ()
  ((uri :initarg :uri :accessor jwks-cache-uri :initform nil)
   (keys :initarg :keys :accessor jwks-cache-keys
         :initform (make-hash-table :test #'equal))
   (fetched-at :initarg :fetched-at :accessor jwks-cache-fetched-at :initform nil)))

(defun jwks-cache-p (x)
  (typep x 'jwks-cache))

(defun make-jwks-cache (&key uri keys)
  (let ((cache (make-instance 'jwks-cache :uri uri)))
    (when keys
      (jwks-cache-ingest cache keys))
    cache))

(defun jwks-cache-put (cache kid jwk)
  (setf (gethash (string kid) (jwks-cache-keys cache)) jwk)
  jwk)

(defun jwks-cache-get (cache kid)
  (gethash (string kid) (jwks-cache-keys cache)))

(defun jwks-cache-ingest (cache source)
  "Load a JWKS object (hash/alist/string) or a list of JWKs into CACHE by kid."
  (let* ((obj (if (or (stringp source) (hash-table-p source) (listp source))
                  (if (and (listp source)
                           (or (null source)
                               (hash-table-p (first source))
                               (and (consp (first source))
                                    (not (stringp (car (first source)))))))
                      source
                      (%decode-json-source source))
                  source))
         (keys (cond
                 ((hash-table-p obj)
                  (%json-vec->list (%json-get obj "keys")))
                 ((and (listp obj) (consp (first obj))
                       (%json-get obj "keys"))
                  (%json-vec->list (%json-get obj "keys")))
                 ((listp obj) obj)
                 (t nil))))
    (dolist (jwk (or keys nil) cache)
      (let ((kid (%json-get jwk "kid")))
        (when kid
          (jwks-cache-put cache kid jwk))))
    (setf (jwks-cache-fetched-at cache) (get-universal-time))
    cache))

(defun fetch-jwks (uri &key http cache)
  "GET JWKS at URI into CACHE (created if omitted). Replaces kids from the document."
  (let* ((cache (or cache (make-jwks-cache :uri uri)))
         (body (funcall (or http #'%oidc-http-get) uri)))
    (setf (jwks-cache-uri cache) (or (jwks-cache-uri cache) uri))
    (jwks-cache-ingest cache body)
    cache))

(defun %only-key (cache)
  (let ((n (hash-table-count (jwks-cache-keys cache)))
        (found nil))
    (when (= n 1)
      (maphash (lambda (k v)
                 (declare (ignore k))
                 (setf found v))
               (jwks-cache-keys cache)))
    found))

(defun %jwks-lookup (jwks kid &key http)
  (cond
    ((null jwks) nil)
    ((jwks-cache-p jwks)
     (or (and kid (jwks-cache-get jwks kid))
         (and kid (jwks-cache-uri jwks) http
              (progn
                (fetch-jwks (jwks-cache-uri jwks) :http http :cache jwks)
                (jwks-cache-get jwks kid)))
         (and (null kid) (%only-key jwks))))
    ((hash-table-p jwks)
     (%jwks-lookup (jwks-cache-ingest (make-jwks-cache) jwks) kid :http http))
    (t jwks)))

(defun %jwt-algorithm (alg)
  (let ((s (string-upcase (string alg))))
    (cond
      ((string= s "RS256") :rs256)
      ((string= s "PS256") :ps256)
      ((string= s "ES256") :es256)
      ((string= s "EDDSA") :eddsa)
      ((string= s "HS256") :hs256)
      ((string= s "HS384") :hs384)
      ((string= s "HS512") :hs512)
      (t (intern s :keyword)))))

(defun %alg-allowed-p (alg allowlist)
  (and (stringp alg)
       (not (string-equal alg "none"))
       (member alg allowlist
               :test (lambda (a b) (string-equal a (string b))))))

(defun %as-string-list (value)
  (cond
    ((null value) nil)
    ((stringp value) (list value))
    ((and (vectorp value) (not (stringp value)))
     (map 'list #'string value))
    ((listp value) (mapcar #'string value))
    (t (list (string value)))))

(defun %aud-matches-p (expected token-aud)
  (let ((want (%as-string-list expected))
        (got (%as-string-list token-aud)))
    (some (lambda (e) (member e got :test #'string=)) want)))

(defun %claim (claims name)
  (or (cdr (assoc name claims :test #'string=))
      (cdr (assoc name claims :test #'equalp))))

(defun %jwk-as-key (jwk)
  "Return something cl-stack-jwt can verify with, or NIL.
   A JWK JSON object cannot be imported yet (egao1980/crypto-protocol#37)."
  (cond
    ((null jwk) nil)
    ((or (hash-table-p jwk)
         (and (listp jwk) (consp (first jwk)) (stringp (car (first jwk)))))
     (error 'oidc-id-token-error
            :message (format nil "JWK (kty ~S) cannot be imported yet; pass :key, or a JWKS cache holding key objects"
                             (%json-get jwk "kty"))))
    (t jwk)))

(defun %claim-fail (claim fmt &rest args)
  (error 'oidc-claim-error :claim claim :message (apply #'format nil fmt args)))

(defun %require-claim (claims name &optional (type t))
  (let ((v (%claim claims name)))
    (unless (and v (typep v type))
      (%claim-fail name "~A missing or not a ~(~A~)" name type))
    v))

(defun %jwt-decode (alg key token leeway now)
  "Signature, alg, exp and nbf through cl-stack-jwt; its conditions become OIDC ones."
  (handler-case
      (cl-stack-jwt:decode (%jwt-algorithm alg) key token :leeway leeway :now now)
    (cl-stack-jwt:jwt-claim-error (e)
      (error 'oidc-claim-error
             :claim (cl-stack-jwt:jwt-claim-error-claim e)
             :cause e
             :message (cl-stack-jwt:jwt-error-message e)))
    (cl-stack-jwt:jwt-error (e)
      (error 'oidc-id-token-error
             :cause e
             :message (format nil "ID token rejected: ~A" (cl-stack-jwt:jwt-error-message e))))))

(defun %check-id-token-claims (claims &key issuer audience nonce leeway now check-times)
  "OIDC Core 3.1.3.7: iss, aud, azp, nonce, and the required claims."
  (%require-claim claims "iss" 'string)
  (%require-claim claims "sub" 'string)
  (%require-claim claims "exp" 'real)
  (%require-claim claims "iat" 'real)
  (unless (string= issuer (%claim claims "iss"))
    (%claim-fail "iss" "iss ~S != ~S" (%claim claims "iss") issuer))
  (let ((aud (%as-string-list (%claim claims "aud")))
        (azp (%claim claims "azp")))
    (unless aud
      (%claim-fail "aud" "aud missing"))
    (unless (%aud-matches-p audience aud)
      (%claim-fail "aud" "aud ~S does not include ~S" aud audience))
    (cond
      (azp
       (unless (and (stringp azp) (member azp (%as-string-list audience) :test #'string=))
         (%claim-fail "azp" "azp ~S is not the client ~S" azp audience)))
      ((rest aud)
       (%claim-fail "azp" "several audiences and no azp"))))
  (when nonce
    (let ((got (%claim claims "nonce")))
      (unless (and (stringp got)
                   (secrets-protocol:constant-time-equal (encoding-protocol:encode got)
                                                         (encoding-protocol:encode (string nonce))))
        (%claim-fail "nonce" "nonce does not match the one sent"))))
  (when check-times
    (let ((exp (%claim claims "exp")))
      (when (>= now (+ exp leeway))
        (%claim-fail "exp" "expired at ~D (now ~D, leeway ~A)" exp now leeway))))
  claims)

(defun validate-id-token (token &key auth discovery jwks issuer audience nonce
                                  (algorithms '("RS256"))
                                  key
                                  http
                                  (verify t)
                                  (leeway 60)
                                  (now (cl-stack-jwt:unix-time)))
  "Validate an ID token (OIDC Core 3.1.3.7) → (values claims-alist header-alist).

   ISSUER (default: DISCOVERY's issuer) and AUDIENCE (default: AUTH's client-id)
   are required. NONCE defaults to AUTH's stored nonce; when known it must match.
   `iss`, `sub`, `aud`, `exp`, `iat` must be present; several audiences need `azp`.
   ALGORITHMS is an allowlist (default (\"RS256\")). JWKS is a JWKS-CACHE, a JWKS
   JSON object, or a single key; KEY overrides the lookup. Signature, `exp` and
   `nbf` are checked by cl-stack-jwt with LEEWAY seconds at NOW (Unix seconds).
   VERIFY NIL skips the signature and `nbf` (tests only); the other checks run.
   Signals OIDC-CLAIM-ERROR for a claim, OIDC-ID-TOKEN-ERROR otherwise; a
   cl-stack-jwt condition behind one is its OAUTH2-ERROR-CAUSE."
  (let ((issuer (or issuer (and discovery (oidc-issuer discovery))))
        (audience (or audience (and auth (oauth2-client-id auth))))
        (nonce (or nonce (and auth (oauth2-nonce auth)))))
    (unless issuer
      (error 'oidc-id-token-error :message "validate-id-token needs :issuer (or :discovery)"))
    (unless audience
      (error 'oidc-id-token-error :message "validate-id-token needs :audience (or :auth with a client-id)"))
    (multiple-value-bind (claims header)
        (handler-case (cl-stack-jwt:inspect-token token)
          (cl-stack-jwt:jwt-error (e)
            (error 'oidc-id-token-error
                   :cause e
                   :message (format nil "ID token rejected: ~A" (cl-stack-jwt:jwt-error-message e)))))
      (let* ((alg (%claim header "alg"))
             (kid (%claim header "kid"))
             (allow (or algorithms '("RS256"))))
        (unless (%alg-allowed-p alg allow)
          (error 'oidc-id-token-error
                 :message (format nil "ID token alg ~S not in allowlist ~S" alg allow)))
        (when verify
          (let ((key (or key (%jwk-as-key (%jwks-lookup jwks kid :http http)))))
            (unless key
              (error 'oidc-id-token-error
                     :message (format nil "no verification key for kid ~S" kid)))
            (setf (values claims header) (%jwt-decode alg key token leeway now))))
        (%check-id-token-claims claims :issuer (string issuer) :audience audience
                                       :nonce nonce :leeway leeway :now now
                                       :check-times (not verify))
        (values claims header)))))

(defun oidc-authorization-url (auth &key scope state
                                      (pkce t)
                                      nonce
                                      extra-params)
  "Authorization URL with scope containing openid and a nonce parameter.
   NONCE defaults to a fresh random value per call, stored on AUTH for
   VALIDATE-ID-TOKEN :AUTH."
  (let* ((scope (merge-scopes "openid" (or scope (oauth2-scope auth))))
         (nonce (or nonce (%random-state))))
    (setf (oauth2-nonce auth) nonce)
    (oauth2-authorization-uri
     auth
     :scope scope
     :state state
     :pkce pkce
     :extra-params (append (list (cons "nonce" nonce)) extra-params))))

(defun oidc-client-credentials! (auth &key scope)
  "Client-credentials grant against AUTH's token URL (OIDC token endpoint)."
  (oauth2-fetch-token! auth :grant :client-credentials :scope scope))

(defun make-oidc-auth (&rest keys &key scope &allow-other-keys)
  "MAKE-OAUTH2-AUTH with openid merged into SCOPE."
  (let ((keys (copy-list keys)))
    (setf (getf keys :scope) (merge-scopes "openid" scope))
    (apply #'make-oauth2-auth keys)))
