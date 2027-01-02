package web

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// fakeIDP est un fournisseur OIDC minimal dont chaque réponse peut être faussée.
type fakeIDP struct {
	*httptest.Server
	key            *rsa.PrivateKey
	user           string
	groups         []string
	challenge      string
	nonce          string
	audience       string
	infoSubject    string
	signWith       *rsa.PrivateKey
	lastAuthSecret string
}

func newFakeIDP(t *testing.T) *fakeIDP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIDP{key: key, signWith: key}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"issuer": f.URL, "authorization_endpoint": f.URL + "/auth", "token_endpoint": f.URL + "/token",
			"userinfo_endpoint": f.URL + "/userinfo", "jwks_uri": f.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, f.lastAuthSecret, _ = r.BasicAuth()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if r.PostFormValue("code") != "bon" || f.lastAuthSecret != "s3cret" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.signWith}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
		body, _ := json.Marshal(map[string]any{"iss": f.URL, "sub": "sujet", "aud": f.audience, "nonce": f.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
		sig, _ := signer.Sign(body)
		id, _ := sig.CompactSerialize()
		reply(w, map[string]any{"access_token": "acces", "token_type": "Bearer", "id_token": id})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"sub": f.infoSubject, "preferred_username": f.user, "groups": f.groups})
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func TestOIDC(t *testing.T) {
	idp := newFakeIDP(t)
	c, s, _ := newClient(t)
	s.Password = ""
	s.OIDC = &OIDC{Issuer: idp.URL, ClientID: "idslite", ClientSecret: "s3cret", RedirectURL: "https://ids.lan/oidc/callback",
		AllowedUsers: []string{"alice"}, AllowedGroups: []string{"ops"}}
	if err := s.OIDC.Validate(); err != nil {
		t.Fatal(err)
	}
	var logins []bool
	s.Login = func(_ netip.Addr, ok bool) { logins = append(logins, ok) }
	c.h = s.Handler()

	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, tc := range []struct {
		name   string
		setup  func()
		query  func(url.Values)
		drop   bool
		code   int
		logins string // tentatives transmises à la détection
	}{
		{"utilisateur autorisé", func() {}, nil, false, 200, "[true]"},
		{"groupe autorisé", func() { idp.user, idp.groups = "bob", []string{"ops"} }, nil, false, 200, "[true]"},
		{"compte inconnu", func() { idp.user = "bob" }, nil, false, 403, "[false]"},
		{"compte sans nom", func() { idp.user = "" }, nil, false, 403, "[false]"},
		{"mauvais state", func() {}, func(q url.Values) { q.Set("state", "x") }, false, 401, "[]"},
		{"mauvais code", func() {}, func(q url.Values) { q.Set("code", "x") }, false, 401, "[]"},
		{"refus du fournisseur", func() {}, func(q url.Values) { q.Set("error", "access_denied") }, false, 401, "[]"},
		{"autre navigateur", func() {}, nil, true, 400, "[]"},
		{"nonce rejoué", func() { idp.nonce = "ancien" }, nil, false, 401, "[]"},
		{"jeton pour un autre client", func() { idp.audience = "autre" }, nil, false, 401, "[]"},
		{"signature d'une autre clé", func() { idp.signWith = other }, nil, false, 401, "[]"},
		{"userinfo d'un autre sujet", func() { idp.infoSubject = "autre" }, nil, false, 401, "[]"},
	} {
		idp.user, idp.groups, idp.audience, idp.infoSubject, idp.signWith, idp.nonce = "alice", nil, "idslite", "sujet", idp.key, ""
		logins, c.c = nil, nil
		tc.setup()
		w := c.do("GET", "/oidc/login", nil)
		to, _ := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusSeeOther || to.Query().Get("code_challenge_method") != "S256" || len(w.Result().Cookies()) != 1 {
			t.Fatalf("départ : %d %s", w.Code, to)
		}
		if !tc.drop {
			c.c = w.Result().Cookies()[0]
			if !c.c.HttpOnly || !c.c.Secure || c.c.SameSite != http.SameSiteLaxMode {
				t.Errorf("cookie mal protégé : %+v", c.c)
			}
		}
		idp.challenge = to.Query().Get("code_challenge")
		if idp.nonce == "" {
			idp.nonce = to.Query().Get("nonce")
		}
		q := url.Values{"code": {"bon"}, "state": {to.Query().Get("state")}}
		if tc.query != nil {
			tc.query(q)
		}
		w = c.do("GET", "/oidc/callback?"+q.Encode(), nil)
		c.c = nil
		for _, k := range w.Result().Cookies() {
			if k.Name == cookie {
				c.c = k
			}
		}
		in := c.do("GET", "/api/state", nil).Code == http.StatusOK
		if w.Code != tc.code || in != (tc.code == http.StatusOK) || fmt.Sprint(logins) != tc.logins {
			t.Errorf("%s : code %d (attendu %d), connecté %v, tentatives %v", tc.name, w.Code, tc.code, in, logins)
		}
	}

	c.c = nil
	if w := c.do("GET", "/oidc/login", nil, "X-Forwarded-For", "203.0.113.9"); w.Code != http.StatusForbidden {
		t.Errorf("connexion OIDC depuis Internet : %d", w.Code)
	}
	// Connexion par mot de passe désactivée : ni formulaire, ni mot de passe accepté.
	if w := c.do("GET", "/login", nil); strings.Contains(w.Body.String(), "password") || !strings.Contains(w.Body.String(), "/oidc/login") {
		t.Errorf("page de connexion : %s", w.Body)
	}
	for _, p := range []string{"", password} {
		if w := c.do("POST", "/login", url.Values{"password": {p}}); w.Code != http.StatusMethodNotAllowed || len(w.Result().Cookies()) != 0 {
			t.Errorf("mot de passe %q : %d", p, w.Code)
		}
	}
}

func TestOIDCUnreachable(t *testing.T) {
	c, s, _ := newClient(t)
	s.OIDC = &OIDC{Name: "Authelia", Issuer: "http://127.0.0.1:1"}
	c.h = s.Handler()
	if w := c.do("GET", "/oidc/login", nil); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "injoignable") {
		t.Errorf("fournisseur arrêté : %d", w.Code)
	}
	c.login() // le mot de passe reste utilisable
}
