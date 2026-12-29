package certcriteria

import (
	"errors"
	"slices"

	"github.com/torob/certhub/internal/storage"
)

// DefaultKeyType is the key type of a request that names none. It is part of the
// identity of a certificate, so a new value selects other certificates. The CLI
// and the operator apply it before they send a request.
const DefaultKeyType = "ecdsa-p384"

// MaxDomains is the highest number of names in one certificate. The server
// stores no certificate with more names. Normalize does not check it: the CLI
// normalizes all its entries at once, and one entry that the server refuses must
// not stop the others.
const MaxDomains = 100

type Criteria struct {
	Domains []string
	KeyType string
	Issuer  string
}

type Normalized struct {
	Domains []string
	KeyType string
	Issuer  string
}

func Normalize(criteria Criteria) (Normalized, error) {
	if len(criteria.Domains) == 0 {
		return Normalized{}, errors.New("domains are required")
	}
	seen := map[string]struct{}{}
	domains := make([]string, 0, len(criteria.Domains))
	for _, domain := range criteria.Domains {
		normalized, err := storage.NormalizeCertificateIdentifier(domain)
		if err != nil {
			return Normalized{}, err
		}
		if _, ok := seen[normalized]; ok {
			return Normalized{}, errors.New("domains must be unique")
		}
		seen[normalized] = struct{}{}
		domains = append(domains, normalized)
	}
	slices.Sort(domains)
	keyType := criteria.KeyType
	if keyType == "" {
		keyType = DefaultKeyType
	}
	switch keyType {
	case "rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384":
	default:
		return Normalized{}, errors.New("key_type is invalid")
	}
	if criteria.Issuer != "" {
		if err := storage.ValidateMachineName(criteria.Issuer, "issuer"); err != nil {
			return Normalized{}, err
		}
	}
	return Normalized{Domains: domains, KeyType: keyType, Issuer: criteria.Issuer}, nil
}
