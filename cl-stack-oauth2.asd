(defsystem "cl-stack-oauth2"
  :version "0.4.0"
  :description "OAuth2 + OIDC token flows for cl-stack-http (scopes, grants, PKCE, discovery, ID tokens)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("cl-stack-http"
               "http-protocol"
               "alexandria"
               "encoding-protocol"
               (:version "crypto-protocol" "0.11.0")
               "secrets-protocol"
               (:version "concurrency-protocol" "0.1.0")
               (:version "json-protocol" "0.4.0")
               (:version "cl-stack-jwt" "0.4.0")
               "quri")
  :properties
  (:cl-repo
   (:ci (:with ("http-backend-async" "event-backend-libuv" "crypto-backend-ironclad" "json-backend-jzon")
         :load-before-test ("http-backend-async" "event-backend-libuv" "crypto-backend-ironclad" "json-backend-jzon"))))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "scope")
               (:file "pkce")
               (:file "auth")
               (:file "token")
               (:file "authorize")
               (:file "http-auth")
               (:file "oidc"))
  :in-order-to ((test-op (test-op "cl-stack-oauth2/tests"))))

(defsystem "cl-stack-oauth2/tests"
  :depends-on ("cl-stack-oauth2" "concurrency-protocol" "crypto-backend-ironclad" "json-backend-jzon" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:module "fixtures"
                :components ((:static-file "id-token-parity.json")
                             (:static-file "id-token-parity.py")
                             (:static-file "jwks-nimbus.json")
                             (:static-file "jwks-authlib.json")
                             (:static-file "jwks-authlib.py")))
               (:file "fake-as")
               (:file "scope-test")
               (:file "auth-test")
               (:file "authorize-test")
               (:file "oidc-test")
               (:file "jwks-test")
               (:file "token-test"))
  :perform (test-op (o c)
                    (unless (symbol-call :rove :run c)
                      (error "tests failed for ~A" (component-name c)))))
