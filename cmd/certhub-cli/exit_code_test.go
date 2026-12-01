package main

import (
	"testing"

	certerrors "github.com/torob/certhub/pkg/errors"
)

func TestExitCodeForAuthorizationErrors(t *testing.T) {
	for _, code := range []string{certerrors.CodeDomainNotAuthorized, certerrors.CodeIssuerNotAuthorized, certerrors.CodeApplicationSourceIPDenied} {
		err := &certerrors.APIError{StatusCode: 403, Envelope: certerrors.Envelope{Code: code}}
		if got := exitCodeForError(err); got != ExitForbidden {
			t.Fatalf("%s: exit code = %d, want %d", code, got, ExitForbidden)
		}
	}
}
