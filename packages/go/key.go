package mandra

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// statementLife is how long a signed statement counts. It is used at once.
const statementLife = time.Minute

// OwnKey is a key pair of a program's own. The private half stays with the
// program; give Public to Mandra, under Keys of the service account or agent.
type OwnKey struct {
	key *ecdsa.PrivateKey
	id  string
}

// NewOwnKey makes a key pair. Keep Private where you keep secrets.
func NewOwnKey() (*OwnKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return newKey(key, "")
}

// ReadOwnKey reads what Private gave: a P-256 private key as a JWK.
func ReadOwnKey(private string) (*OwnKey, error) {
	var k jose.JSONWebKey
	if err := json.Unmarshal([]byte(private), &k); err != nil {
		return nil, errors.New("mandra: the private key is not a JWK") // and never says what it was
	}
	key, ok := k.Key.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("mandra: the private key is not a P-256 private key")
	}
	pair, err1 := key.ECDH()
	public, err2 := key.PublicKey.ECDH()
	if err1 != nil || err2 != nil || !pair.PublicKey().Equal(public) {
		return nil, errors.New("mandra: the halves of the key do not belong together")
	}
	return newKey(key, k.KeyID)
}

func newKey(key *ecdsa.PrivateKey, id string) (*OwnKey, error) {
	if id == "" { // the name of RFC 7638
		sum, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, err
		}
		id = base64.RawURLEncoding.EncodeToString(sum)
	}
	return &OwnKey{key, id}, nil
}

func (k *OwnKey) jwk(half any) string {
	out, err := json.Marshal(jose.JSONWebKey{Key: half, KeyID: k.id, Algorithm: "ES256", Use: "sig"})
	if err != nil {
		panic(err) // a P-256 key always has one
	}
	return string(out)
}

// Private is the whole pair as a JWK, for your secret store.
func (k *OwnKey) Private() string { return k.jwk(k.key) }

// Public is the public half as a JWK, for Mandra. It is no secret.
func (k *OwnKey) Public() string { return k.jwk(&k.key.PublicKey) }

// String leaves the private half out of logs.
func (k OwnKey) String() string   { return "mandra.OwnKey(" + k.id + ")" }
func (k OwnKey) GoString() string { return k.String() }

// NewMachineWithOwnKey signs in with a key pair of the program's own, which is
// the best way for an agent: the private key is never sent, so there is nothing
// to steal on the way or at Mandra.
func NewMachineWithOwnKey(issuer, id string, key *OwnKey) (*Machine, error) {
	if key == nil {
		return nil, errors.New("mandra: the key is missing")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key.key},
		(&jose.SignerOptions{}).WithType("client-authentication+jwt").WithHeader("kid", key.id))
	if err != nil {
		return nil, err
	}
	var m *Machine
	m, err = newMachine(issuer, id, func(_ context.Context, form url.Values) ([2]string, error) {
		at := m.now()
		statement, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": id, "sub": id, "aud": m.issuer, "jti": random(), "iat": at.Unix(), "exp": at.Add(statementLife).Unix(),
		}).Serialize()
		assert(form, id, statement)
		return [2]string{}, err
	})
	return m, err
}
