package workers

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"

	security "github.com/torob/certhub/internal/crypto"
	"github.com/torob/certhub/internal/vaultpki"
)

// wordsOnly matches a text that cannot contain an address or a DNS name.
var wordsOnly = regexp.MustCompile(`^[A-Za-z ]+$`)

// publicErrorText is the text of err for a stored failure message. Viewers and
// Application tokens can read it, but a network error names internal hosts,
// addresses, and ports. So each network error in err becomes a fixed text. The
// answer to a refused request stays, because the user needs it to repair the
// request. The worker log has the full text.
func publicErrorText(err error) string {
	switch e := err.(type) {
	case issuanceFailure:
		return security.RedactValues(publicErrorText(e.err), e.redactions...)
	case *vaultpki.Error:
		return publicVaultErrorText(e)
	case interface{ Unwrap() []error }:
		var texts []string
		for _, cause := range e.Unwrap() {
			texts = append(texts, publicErrorText(cause))
		}
		return strings.Join(texts, "\n")
	}
	text := err.Error()
	if isNetworkError(err) {
		return firstNonEmpty(security.NetworkErrorReason(cutErrorText(text)), "connection failed")
	}
	cause := errors.Unwrap(err)
	if cause == nil {
		// A database error, for example, has only the text of its network error.
		return security.PublicFailureText(cutErrorText(text))
	}
	raw, public := cause.Error(), publicErrorText(cause)
	if !strings.Contains(text, raw) {
		// The wrapper changed the text of its cause and can still have a part
		// of it.
		return public
	}
	return strings.Replace(text, raw, public, 1)
}

// publicVaultErrorText keeps the answer to a refused request and the texts of
// the Vault client. A server error keeps only its status, because the answer can
// hold a storage error with an internal address. Without a status, the error can
// have the text of a network error; the client does not keep its type.
func publicVaultErrorText(err *vaultpki.Error) string {
	if err.StatusCode >= http.StatusInternalServerError {
		return (&vaultpki.Error{Op: err.Op, StatusCode: err.StatusCode}).Error()
	}
	operation := (&vaultpki.Error{Op: err.Op}).Error()
	detail, found := strings.CutPrefix(err.Error(), operation+": ")
	if err.StatusCode != 0 || !found {
		return err.Error()
	}
	reason := security.NetworkErrorReason(detail)
	if reason == "" && wordsOnly.MatchString(detail) {
		reason = detail
	}
	return operation + ": " + firstNonEmpty(reason, "connection failed")
}

// isNetworkError reports whether err itself, not its cause, comes from a
// connection.
func isNetworkError(err error) bool {
	switch err.(type) {
	case net.Error, tls.RecordHeaderError, *tls.CertificateVerificationError,
		x509.CertificateInvalidError, x509.HostnameError, x509.UnknownAuthorityError:
		return true
	default:
		return err == io.EOF || err == io.ErrUnexpectedEOF
	}
}

// cutErrorText limits a text before the search for secret values, which needs
// seconds for each megabyte. An upstream server can choose the length.
func cutErrorText(text string) string {
	return text[:min(len(text), 4*maxLoggedErrorBytes)]
}
