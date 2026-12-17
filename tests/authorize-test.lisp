(in-package #:cl-stack-oauth2/tests)

(deftest pkce-s256-shape
  (let ((p (make-pkce :verifier "verifier-value-012345678901234567890123")))
    (ok (string= "verifier-value-012345678901234567890123" (pkce-verifier p)))
    (ok (string= "S256" (pkce-method p)))
    (ok (plusp (length (pkce-challenge p))))
    (ok (not (find #\= (pkce-challenge p))))))

(deftest authorization-uri-scopes-and-pkce
  (let* ((a (make-oauth2-auth
             :authorize-url "https://as.example/authorize"
             :client-id "cid"
             :redirect-uri "https://app/cb"
             :scope '("openid" "profile")
             :audience "api"
             :resource '("urn:a" "urn:b")))
         (uri (oauth2-authorization-uri a :state "st" :pkce t))
         (q (quri:uri-query-params (quri:uri uri))))
    (ok (search "https://as.example/authorize" uri :test #'char=))
    (ok (equal "code" (cdr (assoc "response_type" q :test #'string=))))
    (ok (equal "openid profile" (cdr (assoc "scope" q :test #'string=))))
    (ok (equal "st" (cdr (assoc "state" q :test #'string=))))
    (ok (equal "api" (cdr (assoc "audience" q :test #'string=))))
    (ok (equal '("urn:a" "urn:b")
               (mapcar #'cdr (remove "resource" q :key #'car :test-not #'string=))))
    (ok (stringp (cdr (assoc "code_challenge" q :test #'string=))))
    (ok (equal "S256" (cdr (assoc "code_challenge_method" q :test #'string=))))
    (ok (stringp (oauth2-code-verifier a)))))

;;; #17: fresh state per request, PKCE S256 by default, state checked on exchange

(defun %code-auth ()
  (make-oauth2-auth :authorize-url "https://as.test/authorize"
                    :token-url "https://as.test/token"
                    :client-id "cid" :client-secret "sec"
                    :redirect-uri "https://app.test/cb"))

(defun %query (uri name)
  (cdr (assoc name (quri:uri-query-params (quri:uri uri)) :test #'string=)))

(deftest authorization-uri-fresh-state-and-pkce
  (let* ((a (%code-auth))
         (u1 (oauth2-authorization-uri a))
         (v1 (oauth2-code-verifier a))
         (u2 (oauth2-authorization-uri a)))
    (ok (string/= (%query u1 "state") (%query u2 "state")))
    (ok (string= (%query u2 "state") (oauth2-state a)))
    (ok (stringp (%query u1 "code_challenge")) "PKCE on by default")
    (ok (equal "S256" (%query u1 "code_challenge_method")))
    (ok (string/= v1 (oauth2-code-verifier a)) "fresh verifier per request")))

(deftest authorization-uri-pkce-off-and-plain-refused
  (ok (null (%query (oauth2-authorization-uri (%code-auth) :pkce nil) "code_challenge")))
  (ok (signals (oauth2-authorization-uri (%code-auth) :pkce (make-pkce :method :plain))
               'oauth2-error))
  (ok (signals (oauth2-authorization-uri (%code-auth) :code-challenge "x"
                                                      :code-challenge-method "plain")
               'oauth2-error)))

(deftest oidc-authorization-url-fresh-nonce
  (let* ((a (make-oidc-auth :authorize-url "https://as.test/authorize"
                            :client-id "cid" :redirect-uri "https://app.test/cb"))
         (n1 (%query (oidc-authorization-url a) "nonce"))
         (n2 (%query (oidc-authorization-url a) "nonce")))
    (ok (string/= n1 n2))
    (ok (string= n2 (oauth2-nonce a)))))

(deftest exchange-code-checks-state
  (let* ((as (make-instance 'fake-as :delay 0))
         (a (%code-auth)))
    (oauth2-authorization-uri a)
    (http-protocol:with-http-backend (as)
      (ok (signals (oauth2-exchange-code! a :code "c1" :state "wrong") 'oauth2-error))
      (ok (signals (oauth2-exchange-code! a :code "c1") 'oauth2-error) "missing state")
      (ok (= 0 (fake-as-token-posts as)) "no request sent")
      (let ((state (oauth2-state a)))
        (oauth2-exchange-code! a :code "c1" :state state)
        (ok (= 1 (fake-as-token-posts as)))
        (ok (string= "T1" (oauth2-access-token a)))
        (ok (null (oauth2-state a)) "state is single-use")
        (ok (signals (oauth2-exchange-code! a :code "c1" :state state) 'oauth2-error)
            "replayed callback")
        (ok (= 1 (fake-as-token-posts as)))))))

(deftest exchange-code-error-hides-secrets
  (let ((a (%code-auth)))
    (oauth2-authorization-uri a)
    (handler-case (progn (oauth2-exchange-code! a :code "c1" :state "wrong-state")
                    (ok nil))
      (oauth2-error (e)
        (let ((text (princ-to-string e)))
          (ok (not (search (oauth2-state a) text)))
          (ok (not (search "wrong-state" text)))
          (ok (not (search (oauth2-code-verifier a) text))))))))
