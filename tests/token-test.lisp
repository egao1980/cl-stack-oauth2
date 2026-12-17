(in-package #:cl-stack-oauth2/tests)

;;; #19: expires_in absent or a string

(defun %expired-auth ()
  (make-oauth2-auth :access-token "old" :expires-at (- (get-universal-time) 100)))

(deftest token-response-without-expires-in
  (let ((a (%expired-auth)))
    (oauth2-apply-token-response!
     a (json-protocol:decode "{\"access_token\":\"new\",\"token_type\":\"Bearer\"}"))
    (ok (string= "new" (oauth2-access-token a)))
    (ok (null (oauth2-expires-at a)) "no known expiry")
    (ok (not (oauth2-expired-p a)))))

(deftest token-response-string-expires-in
  (let ((a (%expired-auth)))
    (oauth2-apply-token-response!
     a (json-protocol:decode "{\"access_token\":\"new\",\"expires_in\":\"3600\"}"))
    (ok (not (oauth2-expired-p a)))
    (ok (<= 3599 (- (oauth2-expires-at a) (get-universal-time)) 3600))))

(deftest token-response-junk-expires-in
  (let ((a (%expired-auth)))
    (oauth2-apply-token-response!
     a (json-protocol:decode "{\"access_token\":\"new\",\"expires_in\":\"soon\"}"))
    (ok (null (oauth2-expires-at a)))
    (ok (not (oauth2-expired-p a)))))

(deftest token-response-missing-access-token-hides-body
  (let ((a (make-oauth2-auth)))
    (handler-case
        (progn
          (oauth2-apply-token-response!
           a (json-protocol:decode "{\"id_token\":\"secret-id-token\"}"))
          (ok nil "should signal"))
      (oauth2-error (e)
        (ok (not (search "secret-id-token" (princ-to-string e))))))))

;;; #20: one refresh for many threads

(defun %shared-auth (&key (access-token "T0") (expires-at 1))
  (make-oauth2-auth :token-url "https://as.test/token"
                    :client-id "cid" :client-secret "sec"
                    :access-token access-token :refresh-token "R0"
                    :expires-at expires-at))

(deftest concurrent-ensure-refreshes-once
  (let* ((as (make-instance 'fake-as))
         (auth (%shared-auth))
         (results (%in-threads
                   8 (lambda ()
                       (http-protocol:with-http-backend (as)
                         (oauth2-ensure-access-token! auth)
                         (oauth2-access-token auth))))))
    (ok (= 1 (fake-as-refreshes as)) "one refresh POST")
    (ok (= 0 (fake-as-rejected as)) "no reused refresh token")
    (ok (every (lambda (r) (equal r "T1")) results))
    (ok (string= "R1" (oauth2-refresh-token auth)))))

(deftest concurrent-401-refreshes-once
  (let* ((as (make-instance 'fake-as :access-token "T-revoked"))
         (auth (%shared-auth :expires-at nil))
         (results (%in-threads
                   6 (lambda ()
                       (http-protocol:with-http-backend (as)
                         (http-protocol:response-status
                          (http:get "https://api.test/resource" :auth auth)))))))
    (ok (= 1 (fake-as-refreshes as)) "one refresh POST")
    (ok (= 0 (fake-as-rejected as)))
    (ok (every (lambda (r) (eql r 200)) results))))
