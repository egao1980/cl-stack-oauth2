(in-package #:cl-stack-oauth2/tests)

;;; #15: ID tokens checked against a JWKS. Reference: tests/fixtures/jwks-nimbus.json
;;; (Nimbus JOSE+JWT, java/run.sh), second opinion jwks-authlib.json (authlib).

(defun %fixture-json (name)
  (json-protocol:decode
   (uiop:read-file-string
    (asdf:system-relative-pathname "cl-stack-oauth2/tests" (format nil "tests/fixtures/~A" name)))))

(defvar *nimbus* nil)

(defun %nimbus ()
  (or *nimbus* (setf *nimbus* (%fixture-json "jwks-nimbus.json"))))

(defun %nimbus-case (name)
  (find name (gethash "cases" (%nimbus)) :key (lambda (c) (gethash "name" c)) :test #'string=))

(defun %nimbus-jwks () (gethash "jwks" (%nimbus)))

(defun %nimbus-jwk (kid)
  (find kid (gethash "keys" (%nimbus-jwks)) :key (lambda (k) (gethash "kid" k)) :test #'string=))

(defparameter *all-algs* '("RS256" "PS256" "ES256" "EdDSA" "HS256"))

(defun %jwks-validate (token jwks &rest keys)
  (apply #'validate-id-token token :jwks jwks :algorithms *all-algs*
                                   :issuer "https://idp.example" :audience "app" :nonce "n1"
                                   :now (gethash "now" (%nimbus))
                                   keys))

(defun %verdict (token jwks &rest keys)
  (handler-case (progn (apply #'%jwks-validate token jwks keys) "ok")
    (oidc-error () "reject")))

(defun %token-header (token)
  (nth-value 1 (cl-stack-jwt:inspect-token token)))

(defun %header-get (token name)
  (cdr (assoc name (%token-header token) :test #'string=)))

(deftest jwks-nimbus-parity
  (let* ((cases (coerce (gethash "cases" (%nimbus)) 'list))
         (authlib (coerce (gethash "cases" (%fixture-json "jwks-authlib.json")) 'list))
         (agree 0) (authlib-agree 0))
    (dolist (c cases)
      (let* ((token (gethash "token" c))
             (cache (make-jwks-cache :keys (%nimbus-jwks)))
             (verdict (%verdict token cache))
             (kids (mapcar #'car (jwks-cache-select cache (%header-get token "alg")
                                                    :kid (%header-get token "kid"))))
             (want-kids (coerce (gethash "selected" c) 'list))
             (other (gethash "expect" (find (gethash "name" c) authlib
                                           :key (lambda (a) (gethash "name" a))
                                           :test #'string=))))
        (ok (equal (gethash "expect" c) verdict)
            (format nil "~A: Nimbus ~A" (gethash "name" c) (gethash "expect" c)))
        (ok (equal want-kids kids)
            (format nil "~A: Nimbus selects ~S" (gethash "name" c) want-kids))
        (when (and (equal (gethash "expect" c) verdict) (equal want-kids kids))
          (incf agree))
        (when (equal other verdict)
          (incf authlib-agree))))
    (ok (= agree (length cases))
        (format nil "~D of ~D agree with Nimbus (verdict and keys)" agree (length cases)))
    ;; authlib selects by kid only (no use / alg filter, no kid → only key):
    ;; reported, not required.
    (ok (<= 0 authlib-agree (length cases))
        (format nil "~D of ~D verdicts agree with authlib" authlib-agree (length cases)))))

(deftest jwks-issue-15-trigger
  "The issue's call: a JWKS JSON string with one RSA key, the token's kid k1."
  (let* ((jwk (alexandria:copy-hash-table (%nimbus-jwk "rsa-1")))
         (token (gethash "token" (%nimbus-case "rs256-kid"))))
    (setf (gethash "kid" jwk) "rsa-1")
    (let ((json (format nil "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"rsa-1\",\"n\":~S,\"e\":~S}]}"
                        (gethash "n" jwk) (gethash "e" jwk))))
      (ok (equal "user" (cdr (assoc "sub" (%jwks-validate token (make-jwks-cache :keys json))
                                     :test #'string=))))
      (ok (equal "user" (cdr (assoc "sub" (%jwks-validate token json) :test #'string=)))
          "a JWKS string as :jwks"))))

(deftest jwks-key-argument
  (let ((token (gethash "token" (%nimbus-case "rs256-kid"))))
    (ok (equal "ok" (%verdict token nil :key (%nimbus-jwk "rsa-1"))) "a JWK as :key")
    (ok (equal "ok" (%verdict token nil :key (crypto-protocol:jwk-public-key (%nimbus-jwk "rsa-1"))))
        "a public key as :key")
    (ok (signals (%jwks-validate token nil :key (%nimbus-jwk "ec-1")) 'oidc-id-token-error)
        "an EC key for RS256")
    (ok (signals (%jwks-validate token nil :key (%hs-key)) 'oidc-id-token-error)
        "octets for RS256")))

(deftest jwks-hmac-only-from-octets
  "HS256 never takes a JWK; octets the caller put in the cache still work."
  (let ((cache (make-jwks-cache :keys (%nimbus-jwks))))
    (jwks-cache-put cache "rsa-1" (%hs-key))
    (ok (equal '("rsa-1") (mapcar #'car (jwks-cache-select cache "HS256" :kid "rsa-1"))))
    (ok (null (jwks-cache-select cache "RS256" :kid "rsa-1")) "octets are no RSA key")
    (ok (null (jwks-cache-select (make-jwks-cache :keys (%nimbus-jwks)) "HS256")))))

(deftest jwks-bad-keys-are-skipped
  (let* ((json (format nil "{\"keys\":[{\"kty\":\"XYZ\",\"kid\":\"odd\"},~
                            {\"kty\":\"RSA\",\"kid\":\"rsa-1\",\"e\":\"AQAB\",\"n\":\"%%%\"},~
                            {\"kty\":\"RSA\",\"kid\":\"rsa-2\",\"e\":\"AQAB\",\"n\":~S}]}"
                       (gethash "n" (%nimbus-jwk "rsa-2"))))
         (cache (make-jwks-cache :keys json)))
    (ok (equal '("rsa-2") (mapcar #'car (jwks-cache-select cache "RS256"))))
    (let ((e (handler-case (%jwks-validate (gethash "token" (%nimbus-case "rs256-kid")) cache)
               (oidc-id-token-error (e) e))))
      (ok (typep e 'oidc-id-token-error) "kid of a malformed key")
      (ok (search "rsa-1" (princ-to-string e)) "names the kid")
      (ok (not (search "%%%" (princ-to-string e))) "no key material"))))

(deftest jwks-caps
  (let ((keys (format nil "{\"keys\":[~{~A~^,~}]}"
                      (loop for i below 5 collect (format nil "{\"kty\":\"XYZ\",\"kid\":\"k~D\"}" i)))))
    (ok (signals (make-jwks-cache :keys keys :max-keys 4) 'oidc-jwks-error) "key count")
    (ok (jwks-cache-p (make-jwks-cache :keys keys :max-keys 5)))
    (ok (signals (make-jwks-cache :keys keys :max-bytes 50) 'oidc-jwks-error) "size")))

;;; Loopback fake authorization server for the JWKS endpoint: an in-process
;;; http-protocol backend; nothing leaves the process.

(defclass fake-jwks (http-protocol:http-backend)
  ((body :initarg :body :accessor fake-jwks-body)
   (status :initarg :status :initform 200 :accessor fake-jwks-status)
   (gets :initform 0 :accessor fake-jwks-gets)
   (urls :initform nil :accessor fake-jwks-urls))
  (:default-initargs :name "fake-jwks"))

(defmethod http-protocol:send ((as fake-jwks) client request &key)
  (declare (ignore client))
  (let ((url (http-protocol:http-request-url request)))
    (incf (fake-jwks-gets as))
    (push url (fake-jwks-urls as))
    (%fake-response (fake-jwks-status as) (fake-jwks-body as) url)))

(defparameter *jwks-url* "http://127.0.0.1:8443/jwks")

(defun %jwks-json (&rest kids)
  (format nil "{\"keys\":[~{~A~^,~}]}"
          (mapcar (lambda (kid)
                    (let ((jwk (%nimbus-jwk kid)) (out (make-string-output-stream)))
                      (write-string "{" out)
                      (loop for (k . v) in (sort (alexandria:hash-table-alist jwk) #'string< :key #'car)
                            for first = t then nil
                            do (format out "~:[,~;~]~S:~S" first k v))
                      (write-string "}" out)
                      (get-output-stream-string out)))
                  kids)))

(defmacro with-fake-jwks ((var &rest initargs) &body body)
  `(let ((,var (make-instance 'fake-jwks ,@initargs)))
     (http-protocol:with-http-backend (,var)
       ,@body)))

(deftest jwks-fetch-on-first-use-then-cached
  (with-fake-jwks (as :body (%jwks-json "rsa-1" "ec-1"))
    (let ((cache (make-jwks-cache :uri *jwks-url*)))
      (ok (equal "ok" (%verdict (gethash "token" (%nimbus-case "rs256-kid")) cache)))
      (ok (equal "ok" (%verdict (gethash "token" (%nimbus-case "es256-kid")) cache)))
      (ok (= 1 (fake-jwks-gets as)) "one GET")
      (ok (equal (list *jwks-url*) (fake-jwks-urls as))))))

(deftest jwks-unknown-kid-refetches-once
  (with-fake-jwks (as :body (%jwks-json "rsa-2"))
    (let ((cache (make-jwks-cache :uri *jwks-url* :min-refresh 0)))
      (fetch-jwks *jwks-url* :cache cache)
      (ok (null (jwks-cache-get cache "rsa-1")))
      ;; the server rotates: rsa-1 in, rsa-2 out
      (setf (fake-jwks-body as) (%jwks-json "rsa-1"))
      (ok (equal "ok" (%verdict (gethash "token" (%nimbus-case "rs256-kid")) cache)))
      (ok (= 2 (fake-jwks-gets as)))
      (ok (null (jwks-cache-get cache "rsa-2")) "a fetched set replaces the old one")
      (ok (equal "reject" (%verdict (gethash "token" (%nimbus-case "rs256-unknown-kid")) cache)))
      (ok (= 3 (fake-jwks-gets as)) "unknown kid: one more GET"))))

(deftest jwks-refresh-rate-limited
  (with-fake-jwks (as :body (%jwks-json "rsa-2"))
    (let ((cache (make-jwks-cache :uri *jwks-url*)))
      (dotimes (i 3)
        (ok (equal "reject" (%verdict (gethash "token" (%nimbus-case "rs256-unknown-kid")) cache))))
      (ok (= 1 (fake-jwks-gets as)) "min-refresh 30 s: no GET per unknown kid"))))

(deftest jwks-max-age
  (with-fake-jwks (as :body (%jwks-json "rsa-1"))
    (let ((cache (make-jwks-cache :uri *jwks-url* :max-age 0 :min-refresh 0)))
      (%verdict (gethash "token" (%nimbus-case "rs256-kid")) cache)
      (%verdict (gethash "token" (%nimbus-case "rs256-kid")) cache)
      (ok (= 2 (fake-jwks-gets as)) "expired set: fetched again"))))

(deftest jwks-fetch-errors
  (with-fake-jwks (as :body (%jwks-json "rsa-1" "rsa-2" "ec-1"))
    (ok (signals (fetch-jwks *jwks-url* :cache (make-jwks-cache :max-bytes 100)) 'oidc-jwks-error)
        "body over the cap")
    (ok (signals (fetch-jwks *jwks-url* :cache (make-jwks-cache :max-keys 2)) 'oidc-jwks-error)
        "too many keys")
    (setf (fake-jwks-status as) 500)
    (ok (signals (fetch-jwks *jwks-url*) 'oidc-jwks-error) "HTTP 500")
    (ok (signals (fetch-jwks "http://idp.example/jwks") 'oidc-jwks-error) "http off loopback")
    (ok (= 3 (fake-jwks-gets as)) "the http URL is never fetched")))

(deftest jwks-refresh-failure-keeps-cached-keys
  "A failed refresh offers USE-CACHED-KEYS when the cache has keys."
  (with-fake-jwks (as :body (%jwks-json "rsa-1"))
    (let ((cache (make-jwks-cache :uri *jwks-url* :max-age 0 :min-refresh 0)))
      (fetch-jwks *jwks-url* :cache cache)
      (setf (fake-jwks-status as) 503)
      (ok (signals (%jwks-validate (gethash "token" (%nimbus-case "rs256-kid")) cache) 'oidc-jwks-error))
      (ok (equal "user"
                 (cdr (assoc "sub"
                             (handler-bind ((oidc-jwks-error
                                              (lambda (e)
                                                (declare (ignore e))
                                                (invoke-restart 'use-cached-keys))))
                               (%jwks-validate (gethash "token" (%nimbus-case "rs256-kid")) cache))
                             :test #'string=)))
          "restart: verified with the cached key"))))

(deftest jwks-kid-rotation-refetch
  "An injected :HTTP function fetches too; the cache's URI is used."
  (let* ((cache (make-jwks-cache :uri "https://idp.example/jwks"))
         (fetched nil))
    (jwks-cache-put cache "old" (%hs-key))
    (ok (equal "ok" (%verdict (gethash "token" (%nimbus-case "rs256-kid")) cache
                              :http (lambda (url)
                                      (setf fetched url)
                                      (%jwks-json "rsa-1")))))
    (ok (string= "https://idp.example/jwks" fetched))))
