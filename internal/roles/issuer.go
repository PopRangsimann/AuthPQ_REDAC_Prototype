package roles

import (
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/protocol/wire"
)

// Issuer signs requester attribute certificates cred_i.
type Issuer struct {
	ID string
	SK sig.PrivateKey
}

// Issue returns a credential for subject with the given attributes.
func (i Issuer) Issue(subject string, attrs []wire.Attr) (wire.Credential, error) {
	c := wire.Credential{Subject: subject, Attrs: attrs, Issuer: i.ID}
	d := c.Digest()
	s, err := sig.Sign(i.SK, d[:])
	c.Sig = s
	return c, err
}
