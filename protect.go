package goaltendauth

import "net/http"

const probeSubject = "urn:goaltend:identity-check"
const checkPath = "/_goaltend/identity-check"

// Protect wraps a user-only handler. Mount health and machine routes separately.
// The reserved deployment check never reaches next, even for a real user.
func (v *Verifier) Protect(next func(http.ResponseWriter, *http.Request, Identity)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := v.verifyUser(r)
		if err == nil && id.Subject == probeSubject && r.Method == "GET" && r.URL.Path == checkPath {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err != nil || id.Subject == probeSubject || r.URL.Path == checkPath {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next(w, r, id)
	})
}
