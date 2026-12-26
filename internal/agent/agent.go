// Package agent relie les autres machines à la machine centrale. L'agent
// analyse sur place et n'envoie que ses alertes et son état. La réponse de la
// machine centrale est toujours vide : elle ne peut rien faire exécuter.
package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

const (
	reportEvery = time.Minute
	silentAfter = 5 * time.Minute
	maxBatch    = 200     // alertes par rapport
	maxReport   = 1 << 20 // octets
	maxSources  = 128
)

// Report est ce qu'un agent envoie.
type Report struct {
	Host     string         `json:"host"`
	Started  time.Time      `json:"started"`
	Problems []string       `json:"problems"`
	Sources  []event.Source `json:"sources"`
	Alerts   []Alert        `json:"alerts"`
}

// Alert est une alerte en attente de transmission.
type Alert struct {
	ID       string        `json:"id"`                 // évite les doublons si une réponse se perd
	Notified bool          `json:"notified,omitempty"` // l'agent a déjà prévenu lui-même
	For      time.Duration `json:"ban_for,omitempty"`  // blocage demandé
	event.Alert
}

// State conserve des données entre deux démarrages.
type State interface {
	Load(name string, v any) bool
	Save(name string, v any)
}

// Key autorise un agent et lui permet de reconnaître la machine centrale.
type Key struct {
	server [32]byte // empreinte de la clé publique de la machine centrale
	secret [32]byte
}

func ParseKey(s string) (k Key, err error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 64 {
		return k, errors.New("clé invalide : copier celle affichée par « idslite agent-add »")
	}
	copy(k.server[:], b)
	copy(k.secret[:], b[32:])
	return k, nil
}

func (k Key) String() string {
	return base64.RawURLEncoding.EncodeToString(append(k.server[:], k.secret[:]...))
}

func (k Key) bearer() string { return base64.RawURLEncoding.EncodeToString(k.secret[:]) }

// clientTLS n'accepte que la machine centrale dont la clé porte l'empreinte. Le
// certificat n'a pas d'autre rôle : ni nom, ni autorité, ni date à vérifier.
func (k Key) clientTLS() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // remplacé par VerifyConnection
		VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 {
				return errors.New("machine centrale sans certificat")
			}
			got := sha256.Sum256(c.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(got[:], k.server[:]) != 1 {
				return errors.New("ce n'est pas la machine centrale attendue")
			}
			return nil
		},
	}
}

// identity renvoie le certificat de la machine centrale et l'empreinte de sa clé.
func identity(key ed25519.PrivateKey) (cert tls.Certificate, print [32]byte, err error) {
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idslite"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return cert, print, err
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sha256.Sum256(spki), err
}
