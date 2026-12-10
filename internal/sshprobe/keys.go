// Package sshprobe connects to a machine over SSH to verify its host key,
// test the access and collect basic facts.
package sshprobe

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// GenerateKey creates an Ed25519 key pair. It returns the private key in
// OpenSSH PEM form and the public key in authorized_keys form.
func GenerateKey(comment string) (privatePEM []byte, authorizedKey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(block), formatAuthorizedKey(sshPub, comment), nil
}

// ParsePrivateKey reads an unencrypted private key and returns its signer
// and its public key in authorized_keys form.
func ParsePrivateKey(privatePEM []byte, comment string) (ssh.Signer, string, error) {
	signer, err := ssh.ParsePrivateKey(privatePEM)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, "", errors.New("the private key is protected by a passphrase")
		}
		return nil, "", errors.New("not a valid private key")
	}
	return signer, formatAuthorizedKey(signer.PublicKey(), comment), nil
}

// ParseAuthorizedKey reads a public key in authorized_keys form.
func ParseAuthorizedKey(line string) (ssh.PublicKey, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("not a valid public key: %w", err)
	}
	return key, nil
}

// Fingerprint returns the SHA-256 fingerprint of a key, as ssh-keygen -l
// prints it.
func Fingerprint(key ssh.PublicKey) string {
	return ssh.FingerprintSHA256(key)
}

func formatAuthorizedKey(key ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if comment != "" {
		line += " " + comment
	}
	return line
}
