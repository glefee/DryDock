package sshprobe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
)

// CertificateLifetime is how long a certificate Drydock signs is valid. It
// only has to last until the machine has accepted the connection.
const CertificateLifetime = 5 * time.Minute

// clockSkew lets a machine whose clock is a little behind accept a
// certificate signed now.
const clockSkew = time.Minute

// Certify returns a signer that presents, along with the key of signer, a
// user certificate signed by authority for principal only. keyID is written
// in the logs of the machine. Port forwarding is granted to a jump host
// only; nothing else is.
func Certify(signer, authority ssh.Signer, principal, keyID string, jumpHost bool, now time.Time) (ssh.Signer, error) {
	if principal == "" || principal == "root" {
		return nil, errors.New("a certificate is never signed for root")
	}
	var serial [8]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return nil, err
	}
	cert := &ssh.Certificate{
		Key:             signer.PublicKey(),
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.UserCert,
		KeyId:           keyID,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(now.Add(-clockSkew).Unix()),          //nolint:gosec // G115: a current time is positive
		ValidBefore:     uint64(now.Add(CertificateLifetime).Unix()), //nolint:gosec // G115: a current time is positive
		Permissions:     ssh.Permissions{Extensions: map[string]string{}},
	}
	if jumpHost {
		cert.Extensions["permit-port-forwarding"] = ""
	}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		return nil, err
	}
	return ssh.NewCertSigner(cert, signer)
}
