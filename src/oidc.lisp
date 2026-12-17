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

(define-condition oidc-jwks-error (oidc-error) ()
  (:documentation "A JWKS document could not be fetched, is not a JWKS, or is over a
cap (MAX-BYTES, MAX-KEYS of its JWKS-CACHE). A failed refresh of a cache that
still holds keys offers the USE-CACHED-KEYS restart."))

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
   (keys :accessor jwks-cache-keys
         :initform (make-hash-table :test #'equal)
         :documentation "kid → JWK, or a key object put with JWKS-CACHE-PUT.")
   (entries :initform nil :accessor %jwks-entries
            :documentation "(kid . JWK-or-key) in document order; kid may be NIL.")
   (imported :initform (make-hash-table :test #'eq) :reader %jwks-imported
             :documentation "JWK → its CRYPTO-PROTOCOL:PUBLIC-KEY, or :UNUSABLE.")
   (fetched-at :initarg :fetched-at :accessor jwks-cache-fetched-at :initform nil)
   (attempted-at :initform nil :accessor %jwks-attempted-at)
   (max-age :initarg :max-age :initform 300 :reader %jwks-max-age)
   (min-refresh :initarg :min-refresh :initform 30 :reader %jwks-min-refresh)
   (max-keys :initarg :max-keys :initform 100 :reader %jwks-max-keys)
   (max-bytes :initarg :max-bytes :initform 51200 :reader %jwks-max-bytes)
   (lock :initform (concurrency-protocol:make-recursive-lock :name "jwks-cache")
         :reader %jwks-lock)))

(defun jwks-cache-p (x)
  (typep x 'jwks-cache))

(defun make-jwks-cache (&key uri keys (max-age 300) (min-refresh 30) (max-keys 100)
                          (max-bytes 51200))
  "A JWKS cache for VALIDATE-ID-TOKEN.
   URI: where the set is fetched (https, or http on a loopback host); fetched on
   first use, again after MAX-AGE seconds, and when a token names an unknown kid,
   at most once per MIN-REFRESH seconds. A fetched set replaces the cached one.
   KEYS: a JWKS (JSON string or octets, hash-table, alist), one JWK, or a list of
   JWKs, loaded now. A document over MAX-BYTES octets or with more than MAX-KEYS
   keys signals OIDC-JWKS-ERROR (Nimbus' defaults: 50 KiB, 5 min)."
  (check-type max-age (real 0))
  (check-type min-refresh (real 0))
  (check-type max-keys (integer 0))
  (check-type max-bytes (integer 0))
  (let ((cache (make-instance 'jwks-cache :uri uri :max-age max-age :min-refresh min-refresh
                                          :max-keys max-keys :max-bytes max-bytes)))
    (when keys
      (jwks-cache-ingest cache keys))
    cache))

(defun %jwks-put (cache kid item)
  (let ((old (and kid (assoc kid (%jwks-entries cache) :test #'equal))))
    (when kid
      (setf (gethash kid (jwks-cache-keys cache)) item))
    (if old
        (setf (cdr old) item)
        (setf (%jwks-entries cache)
              (append (%jwks-entries cache) (list (cons kid item)))))
    item))

(defun jwks-cache-put (cache kid jwk)
  "Put JWK (a JWK object, a CRYPTO-PROTOCOL public key, or HMAC octets / string)
   under KID, replacing the key with that kid."
  (concurrency-protocol:with-lock ((%jwks-lock cache))
    (%jwks-put cache (and kid (string kid)) jwk)))

(defun jwks-cache-get (cache kid)
  (concurrency-protocol:with-lock ((%jwks-lock cache))
    (gethash (string kid) (jwks-cache-keys cache))))

(defun %jwks-fail (fmt &rest args)
  (error 'oidc-jwks-error :message (apply #'format nil fmt args)))

(defun %jwk-object-p (x)
  "A JSON object as json-protocol decodes it: a hash-table or a string-keyed alist."
  (or (hash-table-p x)
      (and (consp x)
           (every (lambda (e) (and (consp e) (stringp (car e)))) x))))

(defun %octets-p (x)
  (typep x '(vector (unsigned-byte 8))))

(defun %jwks-key-list (cache source)
  "The JWKs in SOURCE, within CACHE's caps."
  (let ((max-bytes (%jwks-max-bytes cache))
        (max-keys (%jwks-max-keys cache)))
    (when (and (or (stringp source) (%octets-p source))
               (> (length source) max-bytes))
      (%jwks-fail "JWKS document is over ~D octets" max-bytes))
    (let* ((obj (if (or (stringp source) (%octets-p source))
                    (handler-case (%decode-json-source source)
                      (error () (%jwks-fail "JWKS document is not JSON")))
                    source))
           (keys (cond
                   ((and (%jwk-object-p obj) (%json-get obj "keys"))
                    (%json-vec->list (%json-get obj "keys")))
                   ((and (%jwk-object-p obj) (%json-get obj "kty"))
                    (list obj))
                   ((and (listp obj) (every #'%jwk-object-p obj))
                    obj)
                   (t (%jwks-fail "not a JWKS document")))))
      (unless (listp keys)
        (%jwks-fail "JWKS keys is not an array"))
      (when (> (length keys) max-keys)
        (%jwks-fail "JWKS has ~D keys, more than ~D" (length keys) max-keys))
      keys)))

(defun %jwks-load (cache keys &key replace)
  "Put KEYS (JWK objects) into CACHE; REPLACE drops what it held. Lock held."
  (when replace
    (clrhash (jwks-cache-keys cache))
    (clrhash (%jwks-imported cache))
    (setf (%jwks-entries cache) nil))
  (dolist (jwk keys cache)
    (when (%jwk-object-p jwk)
      (let ((kid (%json-get jwk "kid")))
        (%jwks-put cache (and (stringp kid) kid) jwk)))))

(defun jwks-cache-ingest (cache source)
  "Load a JWKS (JSON string or octets, hash-table, alist), one JWK, or a list of
   JWKs into CACHE, merged by kid. MAX-BYTES / MAX-KEYS → OIDC-JWKS-ERROR."
  (let ((keys (%jwks-key-list cache source)))
    (concurrency-protocol:with-lock ((%jwks-lock cache))
      (%jwks-load cache keys))
    cache))

(defun %check-jwks-url (url)
  (let* ((uri (ignore-errors (quri:uri url)))
         (scheme (and uri (quri:uri-scheme uri))))
    (unless (or (equalp scheme "https")
                (and (equalp scheme "http") (%loopback-host-p (quri:uri-host uri))))
      (%jwks-fail "JWKS URI ~S is not https" url))))

(defun %read-capped (stream max)
  "Octets of STREAM; more than MAX → OIDC-JWKS-ERROR (stops reading there)."
  (let ((buf (make-array (1+ max) :element-type '(unsigned-byte 8)))
        (n 0))
    (loop for end = (read-sequence buf stream :start n)
          while (> end n)
          do (setf n end)
          until (= n (length buf)))
    (when (> n max)
      (%jwks-fail "JWKS document is over ~D octets" max))
    (subseq buf 0 n)))

(defun %jwks-http-get (url max-bytes)
  (handler-case
      (http:with-stream (res :get url)
        (unless (http:response-ok-p res)
          (error 'oidc-jwks-error
                 :status (response-status res)
                 :message (format nil "JWKS HTTP ~A for ~A" (response-status res) url)))
        (%read-capped (http:body-stream res) max-bytes))
    (oidc-error (e) (error e))
    (error (e)
      (error 'oidc-jwks-error :cause e
                              :message (format nil "JWKS GET ~A failed: ~A" url (type-of e))))))

(defun fetch-jwks (uri &key http cache)
  "GET the JWKS at URI into CACHE (made if omitted) → CACHE. The fetched set
   replaces the cached one. URI must be https, or http on a loopback host. The
   default GET goes through cl-stack-http and reads at most the cache's MAX-BYTES;
   HTTP is (lambda (url) json-or-string) instead. A failed GET, a non-2xx status,
   a document that is not a JWKS or is over a cap → OIDC-JWKS-ERROR."
  (%check-jwks-url uri)
  (let ((cache (or cache (make-jwks-cache :uri uri))))
    (concurrency-protocol:with-lock ((%jwks-lock cache))
      (setf (%jwks-attempted-at cache) (get-universal-time))
      (let ((keys (%jwks-key-list cache
                                  (if http
                                      (funcall http uri)
                                      (%jwks-http-get uri (%jwks-max-bytes cache))))))
        (unless (jwks-cache-uri cache)
          (setf (jwks-cache-uri cache) uri))
        (%jwks-load cache keys :replace t)
        (setf (jwks-cache-fetched-at cache) (get-universal-time))))
    cache))

(defun %jwks-refresh (cache http)
  "Fetch CACHE's set again. Lock held. A failure while CACHE holds keys offers
   USE-CACHED-KEYS."
  (if (%jwks-entries cache)
      (restart-case (fetch-jwks (jwks-cache-uri cache) :http http :cache cache)
        (use-cached-keys ()
          :report "Keep the cached JWKS keys."
          cache))
      (fetch-jwks (jwks-cache-uri cache) :http http :cache cache)))

(defun %jwks-keys-for (cache alg kid http)
  "JWKS-CACHE-SELECT, fetching first when the set is missing or older than
   MAX-AGE, and once more for an unknown KID; both at most every MIN-REFRESH."
  (concurrency-protocol:with-lock ((%jwks-lock cache))
    (flet ((may-fetch-p ()
             (let ((tried (%jwks-attempted-at cache)))
               (and (jwks-cache-uri cache)
                    (or (null tried)
                        (>= (- (get-universal-time) tried) (%jwks-min-refresh cache)))))))
      (let ((fetched (jwks-cache-fetched-at cache)))
        (when (and (may-fetch-p)
                   (or (null fetched)
                       (>= (- (get-universal-time) fetched) (%jwks-max-age cache))))
          (%jwks-refresh cache http)))
      (or (%jwks-select cache alg kid)
          (when (and kid
                     (not (nth-value 1 (gethash kid (jwks-cache-keys cache))))
                     (may-fetch-p))
            (%jwks-refresh cache http)
            (%jwks-select cache alg kid))))))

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

(defparameter *jws-key-types*
  ;; JWS alg → JWK kty, crv; CRYPTO-PROTOCOL key-algorithm, curve (RFC 7518 3.1, 8037)
  '(("RS256" "RSA" nil :rsa nil)
    ("PS256" "RSA" nil :rsa nil)
    ("ES256" "EC" "P-256" :ec :p-256)
    ("EdDSA" "OKP" "Ed25519" :ed25519 nil))
  "Asymmetric JWS algorithms cl-stack-jwt verifies, with the key type each needs.")

(defun %hmac-alg-p (alg)
  (member alg '("HS256" "HS384" "HS512") :test #'equal))

(defun %public-key-fits-p (key type)
  (and (typep key 'crypto-protocol:public-key)
       (eq (crypto-protocol:key-algorithm key) (fourth type))
       (or (null (fifth type))
           (eq (crypto-protocol:key-curve key) (fifth type)))))

(defun %jwk-fits-p (jwk alg type)
  "RFC 7517 4.2-4.4: kty (and crv) for ALG, use sig, key_ops verify, alg ALG;
   absent members do not restrict."
  (let ((use (%json-get jwk "use"))
        (ops (%json-get jwk "key_ops"))
        (key-alg (%json-get jwk "alg")))
    (and (equal (%json-get jwk "kty") (second type))
         (or (null (third type)) (equal (%json-get jwk "crv") (third type)))
         (or (null use) (equal use "sig"))
         (or (null ops)
             (let ((ops (%json-vec->list ops)))
               (and (listp ops) (member "verify" ops :test #'equal))))
         (or (null key-alg) (equal key-alg alg)))))

(defun %import-jwk (jwk cache)
  "CRYPTO-PROTOCOL:JWK-PUBLIC-KEY of JWK, or NIL when it does not import
   (unsupported or malformed); remembered in CACHE."
  (flet ((import-key ()
           (handler-case (crypto-protocol:jwk-public-key jwk)
             (crypto-protocol:crypto-error () :unusable))))
    (let ((key (if cache
                   (or (gethash jwk (%jwks-imported cache))
                       (setf (gethash jwk (%jwks-imported cache)) (import-key)))
                   (import-key))))
      (and (not (eq key :unusable)) key))))

(defun %verification-key (item alg &optional cache)
  "The key in ITEM that may verify a JWS with ALG, or NIL. HMAC algorithms take
   octets or a string only, never a JWK; the others a public key or a JWK of
   their key type (*JWS-KEY-TYPES*)."
  (let ((type (assoc alg *jws-key-types* :test #'equal)))
    (cond
      ((%hmac-alg-p alg)
       (and (or (stringp item) (%octets-p item)) item))
      ((null type) nil)
      ((typep item 'crypto-protocol:public-key)
       (and (%public-key-fits-p item type) item))
      ((%jwk-object-p item)
       (and (%jwk-fits-p item alg type)
            (let ((key (%import-jwk item cache)))
              (and key (%public-key-fits-p key type) key))))
      (t nil))))

(defun jwks-cache-select (cache alg &key kid)
  "Keys in CACHE that may verify a JWS with ALG (\"RS256\", \"PS256\", \"ES256\",
   \"EdDSA\", \"HS256\" ...) → list of (kid . key), in document order. With KID only
   keys with that kid; without, every key that fits (as Nimbus' JWKMatcher). A
   JWK fits when its kty (and crv) is ALG's, `use` is absent or \"sig\", `key_ops`
   absent or with \"verify\", `alg` absent or ALG, and it imports with
   CRYPTO-PROTOCOL:JWK-PUBLIC-KEY (others are skipped). HMAC algorithms take only
   octets or strings put with JWKS-CACHE-PUT, never a JWK. Does not fetch."
  (concurrency-protocol:with-lock ((%jwks-lock cache))
    (%jwks-select cache alg kid)))

(defun %jwks-select (cache alg kid)
  (loop for (k . item) in (%jwks-entries cache)
        for key = (and (or (null kid) (equal k kid))
                       (%verification-key item alg cache))
        when key collect (cons k key)))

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

(defun %verification-keys (alg kid key jwks http)
  "(kid . key) candidates for ALG: KEY when given, else from JWKS."
  (cond
    (key
     (let ((fit (%verification-key key alg)))
       (cond (fit (list (cons kid fit)))
             ((or (stringp key) (%octets-p key) (%jwk-object-p key)
                  (typep key 'crypto-protocol:public-key))
              nil)
             ;; another key object: cl-stack-jwt and crypto-protocol check it
             (t (list (cons kid key))))))
    ((null jwks) nil)
    ((jwks-cache-p jwks) (%jwks-keys-for jwks alg kid http))
    ((or (%octets-p jwks) (typep jwks 'crypto-protocol:public-key))
     (let ((fit (%verification-key jwks alg)))
       (and fit (list (cons kid fit)))))
    (t (%jwks-select (make-jwks-cache :keys jwks) alg kid))))

(defun %jwt-decode-any (alg keys token leeway now)
  "%JWT-DECODE with the first of KEYS whose signature holds."
  (let ((last nil))
    (dolist (k keys (error last))
      (handler-case (return (%jwt-decode alg (cdr k) token leeway now))
        (oidc-claim-error (e) (error e))
        (oidc-id-token-error (e) (setf last e))))))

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
   ALGORITHMS is an allowlist (default (\"RS256\")). JWKS is a JWKS-CACHE (fetched
   from its URI as needed, HTTP as in FETCH-JWKS), a JWKS document or JWK, or a
   single key; KEY (a key or a JWK) overrides it. Only keys whose type fits the
   token's `alg` are used (JWKS-CACHE-SELECT); with no `kid` each fitting key is
   tried. Signature, `exp` and `nbf` are checked by cl-stack-jwt with LEEWAY
   seconds at NOW (Unix seconds). VERIFY NIL skips the signature and `nbf` (tests
   only); the other checks run. Signals OIDC-CLAIM-ERROR for a claim,
   OIDC-JWKS-ERROR for a JWKS fetch, OIDC-ID-TOKEN-ERROR otherwise; a cl-stack-jwt
   condition behind one is its OAUTH2-ERROR-CAUSE."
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
          (let ((keys (%verification-keys alg kid key jwks http)))
            (unless keys
              (error 'oidc-id-token-error
                     :message (format nil "no ~A verification key~@[ for kid ~S~]" alg kid)))
            (setf (values claims header) (%jwt-decode-any alg keys token leeway now))))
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
