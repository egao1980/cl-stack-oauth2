(in-package #:cl-stack-oauth2)

(defun %random-state (&optional (nbytes 16))
  (%b64url-octets (secrets-protocol:random-bytes nbytes)))

(defun oauth2-authorization-uri (auth &key scope state
                                        (pkce t)
                                        code-challenge code-challenge-method
                                        response-type
                                        extra-params)
  "Build authorization endpoint URI (RFC 6749 §4.1.1 + PKCE).

   SCOPE defaults to AUTH's requested scope (string|list).
   STATE defaults to a fresh random value per call; it is stored on AUTH for
   OAUTH2-EXCHANGE-CODE! to check.
   PKCE: T (default) generates a fresh S256 pair per call, a MAKE-PKCE result
   uses it, NIL sends none. The verifier is stored on AUTH. Method `plain` is
   refused (RFC 9700 2.1.1).
   Returns URI string."
  (let* ((base (or (oauth2-authorize-url auth)
                   (error 'oauth2-error :message "oauth2-auth :authorize-url required")))
         (client-id (or (oauth2-client-id auth)
                        (error 'oauth2-error :message "authorize needs :client-id")))
         (redirect (or (oauth2-redirect-uri auth)
                       (error 'oauth2-error :message "authorize needs :redirect-uri")))
         (scope (normalize-scope (or scope (oauth2-scope auth))))
         (state (or state (%random-state)))
         (pkce (cond
                 (code-challenge nil)
                 ((eq pkce t) (make-pkce))
                 (t pkce)))
         (challenge (or code-challenge (and pkce (pkce-challenge pkce))))
         (method (or code-challenge-method (and pkce (pkce-method pkce))
                     (and challenge "S256")))
         (params
           (append
            (list (cons "response_type" (or response-type "code"))
                  (cons "client_id" client-id)
                  (cons "redirect_uri" redirect)
                  (cons "state" state))
            (when scope (list (cons "scope" scope)))
            (when (oauth2-audience auth)
              (list (cons "audience" (oauth2-audience auth))))
            (%resource-params (oauth2-resource auth))
            (when challenge
              (list (cons "code_challenge" challenge)
                    (cons "code_challenge_method" method)))
            (oauth2-extra-params auth)
            extra-params)))
    (when (and challenge (not (string= method "S256")))
      (error 'oauth2-error
             :message (format nil "PKCE method ~S refused: use S256" method)))
    (%with-auth-lock (auth)
      (setf (oauth2-state auth) state)
      (when pkce
        (setf (oauth2-code-verifier auth) (pkce-verifier pkce)))
      (when scope
        (setf (oauth2-scope auth) scope)))
    (let ((uri (quri:uri base)))
      (setf (quri:uri-query-params uri)
            (append (quri:uri-query-params uri) params))
      (quri:render-uri uri))))
