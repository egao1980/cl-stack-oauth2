(in-package #:cl-stack-oauth2/tests)

;;; In-process fake authorization server: an http-protocol backend that
;;; answers the token endpoint and one protected resource. No network.
;;; Refresh tokens rotate; a reused one gets invalid_grant (RFC 9700 4.14.2).

(defclass fake-as (http-protocol:http-backend)
  ((lock :initform (concurrency-protocol:make-lock :name "fake-as") :reader fake-as-lock)
   (token-posts :initform 0 :accessor fake-as-token-posts)
   (refreshes :initform 0 :accessor fake-as-refreshes)
   (rejected :initform 0 :accessor fake-as-rejected)
   (refresh-token :initarg :refresh-token :initform "R0" :accessor fake-as-refresh-token)
   (access-token :initarg :access-token :initform "T0" :accessor fake-as-access-token)
   (generation :initform 0 :accessor fake-as-generation)
   (delay :initarg :delay :initform 0.05 :reader fake-as-delay)
   (token-body :initarg :token-body :initform nil :reader fake-as-token-body))
  (:default-initargs :name "fake-as"))

(defun %fake-response (status json url)
  (make-instance 'http-protocol:http-response
                 :status status
                 :headers (let ((h (make-hash-table :test #'equal)))
                            (setf (gethash "content-type" h) "application/json")
                            h)
                 :body (encoding-protocol:encode json)
                 :url url))

(defun %form (request name)
  (cdr (assoc name (http-protocol:http-request-form-data request) :test #'string=)))

(defun %fake-token (as request)
  (concurrency-protocol:with-lock ((fake-as-lock as))
    (incf (fake-as-token-posts as)))
  ;; widen the race window
  (sleep (fake-as-delay as))
  (concurrency-protocol:with-lock ((fake-as-lock as))
    (let ((grant (%form request "grant_type")))
      (cond
        ((fake-as-token-body as) (fake-as-token-body as))
        ((and (string= grant "refresh_token")
              (not (equal (%form request "refresh_token") (fake-as-refresh-token as))))
         (incf (fake-as-rejected as))
         (values 400 "{\"error\":\"invalid_grant\"}"))
        (t
         (when (string= grant "refresh_token")
           (incf (fake-as-refreshes as)))
         (let ((n (incf (fake-as-generation as))))
           (setf (fake-as-access-token as) (format nil "T~D" n)
                 (fake-as-refresh-token as) (format nil "R~D" n))
           (format nil "{\"access_token\":\"T~D\",\"refresh_token\":\"R~D\",\"token_type\":\"Bearer\",\"expires_in\":3600}"
                   n n)))))))

(defmethod http-protocol:send ((as fake-as) client request &key)
  (declare (ignore client))
  (let ((url (http-protocol:http-request-url request)))
    (cond
      ((search "/token" url)
       (multiple-value-bind (a b) (%fake-token as request)
         (if (integerp a)
             (%fake-response a b url)
             (%fake-response 200 a url))))
      (t
       (let ((auth (http-protocol:http-request-auth request)))
         (sleep (fake-as-delay as))
         (if (equal auth (list :bearer (fake-as-access-token as)))
             (%fake-response 200 "{\"ok\":true}" url)
             (%fake-response 401 "{\"error\":\"invalid_token\"}" url)))))))

(defun %in-threads (n fn)
  "Run FN in N threads; → list of each thread's value or the error it signalled."
  (let ((threads
          (loop repeat n
                collect (concurrency-protocol:make-thread
                         (lambda ()
                           (handler-case (funcall fn)
                             (error (e) e)))
                         :name "oauth2-test"))))
    (mapcar #'concurrency-protocol:join-thread threads)))
