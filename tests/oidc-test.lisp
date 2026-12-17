(in-package #:cl-stack-oauth2/tests)

(defparameter *oidc-discovery-json*
  "{
  \"issuer\": \"https://idp.example\",
  \"authorization_endpoint\": \"https://idp.example/authorize\",
  \"token_endpoint\": \"https://idp.example/token\",
  \"jwks_uri\": \"https://idp.example/jwks\",
  \"userinfo_endpoint\": \"https://idp.example/userinfo\",
  \"id_token_signing_alg_values_supported\": [\"RS256\"]
}")

(deftest parse-discovery-fixture
  (let ((d (parse-oidc-discovery *oidc-discovery-json*)))
    (ok (oidc-discovery-p d))
    (ok (string= "https://idp.example" (oidc-issuer d)))
    (ok (string= "https://idp.example/authorize" (oidc-authorization-endpoint d)))
    (ok (string= "https://idp.example/token" (oidc-token-endpoint d)))
    (ok (string= "https://idp.example/jwks" (oidc-jwks-uri d)))
    (ok (string= "https://idp.example/userinfo" (oidc-userinfo-endpoint d)))))

(deftest fetch-discovery-injected-http
  (let ((seen nil))
    (let ((d (fetch-oidc-discovery
              "https://idp.example"
              :http (lambda (url)
                      (setf seen url)
                      *oidc-discovery-json*))))
      (ok (string= "https://idp.example/.well-known/openid-configuration" seen))
      (ok (string= "https://idp.example" (oidc-issuer d))))))

(deftest apply-discovery-to-auth
  (let ((a (make-oauth2-auth :client-id "cid"))
        (d (parse-oidc-discovery *oidc-discovery-json*)))
    (apply-oidc-discovery! a d)
    (ok (string= "https://idp.example/authorize" (oauth2-authorize-url a)))
    (ok (string= "https://idp.example/token" (oauth2-token-url a)))))

(deftest oidc-authorization-url-openid-nonce
  (let* ((a (make-oidc-auth
             :authorize-url "https://idp.example/authorize"
             :client-id "cid"
             :redirect-uri "https://app/cb"
             :scope "profile"))
         (uri (oidc-authorization-url a :state "st" :nonce "n-1" :pkce t))
         (q (quri:uri-query-params (quri:uri uri))))
    (ok (equal "openid profile" (cdr (assoc "scope" q :test #'string=))))
    (ok (equal "n-1" (cdr (assoc "nonce" q :test #'string=))))
    (ok (string= "n-1" (oauth2-nonce a)))
    (ok (stringp (oauth2-code-verifier a)))))

(defun %hs-key ()
  (encoding-protocol:encode "secret-key-123456789012345678901234"))

(defun %id-token (&key (iss "https://idp.example")
                    (aud "app")
                    (nonce "n1")
                    (sub "user")
                    (exp (+ (cl-stack-jwt:unix-time) 3600))
                    (iat (cl-stack-jwt:unix-time))
                    azp
                    (kid "k1"))
  "HS256 ID token; a claim passed as :NONE is left out."
  (cl-stack-jwt:encode
   :hs256 (%hs-key)
   (remove :none
           `(("iss" . ,iss)
             ("aud" . ,aud)
             ("nonce" . ,nonce)
             ("sub" . ,sub)
             ("exp" . ,exp)
             ("iat" . ,iat)
             ,@(when azp `(("azp" . ,azp))))
           :key #'cdr)
   :headers `(("kid" . ,kid))))

(deftest validate-id-token-ok
  (let ((tok (%id-token)))
    (multiple-value-bind (claims header)
        (validate-id-token tok
                           :algorithms '("HS256")
                           :key (%hs-key)
                           :issuer "https://idp.example"
                           :audience "app"
                           :nonce "n1")
      (ok (equal "user" (cdr (assoc "sub" claims :test #'string=))))
      (ok (equal "HS256" (cdr (assoc "alg" header :test #'string=)))))))

(deftest validate-id-token-jwks-kid
  (let* ((tok (%id-token :kid "rot-1"))
         (cache (make-jwks-cache)))
    (jwks-cache-put cache "rot-1" (%hs-key))
    (ok (equal "user"
               (cdr (assoc "sub"
                           (validate-id-token tok
                                              :algorithms '("HS256")
                                              :jwks cache
                                              :issuer "https://idp.example"
                                              :audience "app"
                                              :nonce "n1")
                           :test #'string=))))))

(deftest validate-id-token-bad-iss
  (ok (signals (validate-id-token (%id-token)
                                  :algorithms '("HS256")
                                  :key (%hs-key)
                                  :issuer "https://other.example"
                                  :audience "app"
                                  :nonce "n1")
               'oidc-claim-error)))

(deftest validate-id-token-bad-aud
  (ok (signals (validate-id-token (%id-token)
                                  :algorithms '("HS256")
                                  :key (%hs-key)
                                  :issuer "https://idp.example"
                                  :audience "other-app"
                                  :nonce "n1")
               'oidc-claim-error)))

(deftest validate-id-token-bad-nonce
  (ok (signals (validate-id-token (%id-token)
                                  :algorithms '("HS256")
                                  :key (%hs-key)
                                  :issuer "https://idp.example"
                                  :audience "app"
                                  :nonce "nope")
               'oidc-claim-error)))

(deftest validate-id-token-alg-not-allowed
  (ok (signals (validate-id-token (%id-token)
                                  :algorithms '("RS256")
                                  :key (%hs-key)
                                  :issuer "https://idp.example")
               'oidc-id-token-error)))

(deftest jwks-kid-rotation-refetch
  (let* ((tok (%id-token :kid "new"))
         (cache (make-jwks-cache :uri "https://idp.example/jwks"))
         (fetched nil))
    (jwks-cache-put cache "old" (%hs-key))
    (validate-id-token tok
                       :algorithms '("HS256")
                       :jwks cache
                       :http (lambda (url)
                               (setf fetched url)
                               (jwks-cache-put cache "new" (%hs-key))
                               (let ((ht (make-hash-table :test #'equal)))
                                 (setf (gethash "keys" ht) #())
                                 ht))
                       :issuer "https://idp.example"
                       :audience "app"
                       :nonce "n1")
    (ok (string= "https://idp.example/jwks" fetched))))

(deftest apply-token-captures-id-token
  (let* ((a (make-oauth2-auth :scope "openid"))
         (ht (make-hash-table :test #'equal)))
    (setf (gethash "access_token" ht) "atk"
          (gethash "id_token" ht) "header.payload.sig"
          (gethash "expires_in" ht) 60)
    (oauth2-apply-token-response! a ht)
    (ok (string= "atk" (oauth2-access-token a)))
    (ok (string= "header.payload.sig" (oauth2-id-token a)))))

;;; #21: cl-stack-jwt 0.4.0 checks exp/nbf; leeway and now pass through

(defun %validate (token &rest keys)
  (apply #'validate-id-token token
         (append keys (list :algorithms '("HS256") :key (%hs-key)
                            :issuer "https://idp.example" :audience "app"))))

(defun %claim-error-of (thunk)
  "The OIDC-CLAIM-ERROR THUNK signals → (claim cause), or :NONE."
  (handler-case (progn (funcall thunk) :none)
    (oidc-claim-error (e) (list (oidc-error-claim e) (oauth2-error-cause e)))))

(deftest validate-id-token-leeway-and-now
  (let ((now (cl-stack-jwt:unix-time)))
    (ok (validate-id-token (%id-token :exp (- now 30))
                           :algorithms '("HS256") :key (%hs-key)
                           :issuer "https://idp.example" :audience "app")
        "inside the 60 s default leeway")
    (ok (%validate (%id-token :exp (- now 1000) :iat (- now 2000)) :now (- now 1500))
        ":now in the past")
    (destructuring-bind (claim cause)
        (%claim-error-of (lambda () (%validate (%id-token :exp (- now 100)))))
      (ok (equal "exp" claim))
      (ok (typep cause 'cl-stack-jwt:jwt-expired)))
    (ok (equal "exp" (first (%claim-error-of
                             (lambda () (%validate (%id-token :exp (- now 30))
                                                   :leeway 0))))))))

(defun %nbf-token (now)
  (cl-stack-jwt:encode
   :hs256 (%hs-key)
   `(("iss" . "https://idp.example") ("aud" . "app") ("sub" . "u") ("iat" . ,now)
     ("exp" . ,(+ now 3600)) ("nbf" . ,(+ now 600)))))

(deftest validate-id-token-nbf
  (let ((now (cl-stack-jwt:unix-time)))
    (ok (equal "nbf" (first (%claim-error-of (lambda () (%validate (%nbf-token now)))))))))

;;; #16: required claims and arguments, values from AUTH / DISCOVERY

(deftest validate-id-token-requires-exp-iat-sub
  (ok (equal "exp" (first (%claim-error-of (lambda () (%validate (%id-token :exp :none)))))))
  (ok (equal "iat" (first (%claim-error-of (lambda () (%validate (%id-token :iat :none)))))))
  (ok (equal "sub" (first (%claim-error-of (lambda () (%validate (%id-token :sub :none)))))))
  (ok (equal "iss" (first (%claim-error-of (lambda () (%validate (%id-token :iss :none))))))))

(deftest validate-id-token-requires-issuer-and-audience
  (ok (signals (validate-id-token (%id-token) :algorithms '("HS256") :key (%hs-key)
                                              :audience "app")
               'oidc-id-token-error)
      "no :issuer")
  (ok (signals (validate-id-token (%id-token) :algorithms '("HS256") :key (%hs-key)
                                              :issuer "https://idp.example")
               'oidc-id-token-error)
      "no :audience"))

(deftest validate-id-token-from-auth-and-discovery
  (let ((d (parse-oidc-discovery *oidc-discovery-json*))
        (a (make-oidc-auth :client-id "app" :nonce "n1")))
    (ok (validate-id-token (%id-token) :algorithms '("HS256") :key (%hs-key)
                                       :auth a :discovery d))
    (ok (equal "nonce"
               (first (%claim-error-of
                       (lambda ()
                         (validate-id-token (%id-token :nonce "other")
                                            :algorithms '("HS256") :key (%hs-key)
                                            :auth a :discovery d))))))
    (ok (equal "aud"
               (first (%claim-error-of
                       (lambda ()
                         (validate-id-token (%id-token :aud "someone-else")
                                            :algorithms '("HS256") :key (%hs-key)
                                            :auth a :discovery d))))))))

(deftest validate-id-token-azp
  (ok (%validate (%id-token :aud #("app" "other") :azp "app")))
  (ok (equal "azp" (first (%claim-error-of
                           (lambda () (%validate (%id-token :aud #("app" "other"))))))))
  (ok (equal "azp" (first (%claim-error-of
                           (lambda () (%validate (%id-token :azp "other"))))))))

(deftest validate-id-token-unverified-still-checks-claims
  (ok (equal "exp" (first (%claim-error-of
                           (lambda ()
                             (validate-id-token (%id-token :exp (- (cl-stack-jwt:unix-time) 100))
                                                :verify nil :algorithms '("HS256")
                                                :issuer "https://idp.example"
                                                :audience "app")))))))

;;; Parity with authlib CodeIDToken (fixture + generator in tests/fixtures/)

(defun %parity-fixture ()
  (json-protocol:decode
   (uiop:read-file-string
    (asdf:system-relative-pathname "cl-stack-oauth2/tests"
                                   "tests/fixtures/id-token-parity.json"))))

(defun %hash->alist (ht)
  (let (out)
    (maphash (lambda (k v) (push (cons k v) out)) ht)
    (nreverse out)))

(defun %parity-outcome (fixture case)
  (let ((token (cl-stack-jwt:encode :hs256 (%hs-key)
                                    (%hash->alist (gethash "claims" case)))))
    (handler-case
        (progn
          (validate-id-token token :algorithms '("HS256") :key (%hs-key)
                                   :issuer (gethash "issuer" fixture)
                                   :audience (gethash "client_id" fixture)
                                   :nonce (gethash "nonce" fixture)
                                   :leeway (gethash "leeway" fixture)
                                   :now (gethash "now" fixture))
          "ok")
      (oidc-claim-error (e) (oidc-error-claim e)))))

(deftest validate-id-token-authlib-parity
  (let* ((fixture (%parity-fixture))
         (cases (coerce (gethash "cases" fixture) 'list))
         (agree (count-if (lambda (c)
                            (equal (gethash "expect" c) (%parity-outcome fixture c)))
                          cases)))
    (dolist (c cases)
      (ok (equal (gethash "expect" c) (%parity-outcome fixture c))
          (format nil "~A: authlib ~A" (gethash "name" c) (gethash "expect" c))))
    (ok (= agree (length cases))
        (format nil "~D of ~D agree with authlib" agree (length cases)))))

;;; #18: discovery issuer must equal the requested issuer; https endpoints

(defun %discovery-json (issuer &key (endpoint-base issuer))
  (format nil "{\"issuer\":~S,\"authorization_endpoint\":\"~A/authorize\",\"token_endpoint\":\"~A/token\",\"jwks_uri\":\"~A/jwks\"}"
          issuer endpoint-base endpoint-base endpoint-base))

(defun %fetch-discovery (issuer json)
  (fetch-oidc-discovery issuer :http (lambda (url) (declare (ignore url)) json)))

(deftest discovery-issuer-mismatch
  (ok (signals (%fetch-discovery "https://idp.example"
                                 "{\"issuer\":\"https://evil.example\",\"token_endpoint\":\"http://evil.example/token\"}")
               'oidc-error))
  (ok (signals (%fetch-discovery "https://idp.example" (%discovery-json "https://idp.example/"))
               'oidc-error)
      "exact match")
  (ok (string= "https://tenant.example/"
               (oidc-issuer (%fetch-discovery "https://tenant.example/"
                                              (%discovery-json "https://tenant.example/"
                                                               :endpoint-base "https://tenant.example"))))
      "trailing slash as the provider writes it"))

(deftest discovery-endpoint-schemes
  (ok (signals (%fetch-discovery "https://idp.example"
                                 (%discovery-json "https://idp.example"
                                                  :endpoint-base "http://idp.example"))
               'oidc-error)
      "http token endpoint")
  (ok (signals (%fetch-discovery "http://idp.example" (%discovery-json "http://idp.example"))
               'oidc-error)
      "http issuer off loopback")
  (ok (oidc-discovery-p (%fetch-discovery "http://127.0.0.1:8080"
                                          (%discovery-json "http://127.0.0.1:8080"))))
  (ok (oidc-discovery-p (%fetch-discovery "http://localhost:8080"
                                          (%discovery-json "http://localhost:8080")))))
