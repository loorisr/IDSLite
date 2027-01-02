package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcTimeout  = 10 * time.Second
	oidcLoginTTL = 10 * time.Minute
)

// OIDC règle la connexion par un fournisseur OpenID Connect, comme Authelia.
type OIDC struct {
	Name          string   `yaml:"name"`
	Issuer        string   `yaml:"issuer"`
	ClientID      string   `yaml:"client_id"`
	ClientSecret  string   `yaml:"client_secret"`
	RedirectURL   string   `yaml:"redirect_url"`
	AllowedUsers  []string `yaml:"allowed_users"`
	AllowedGroups []string `yaml:"allowed_groups"`
}

// Validate vérifie les réglages et complète le nom affiché.
func (c *OIDC) Validate() error {
	if c.Issuer == "" || c.ClientID == "" || c.ClientSecret == "" || c.RedirectURL == "" {
		return errors.New("issuer, client_id, client_secret et redirect_url sont obligatoires")
	}
	// Sans liste, tout compte du fournisseur pourrait se connecter.
	if len(c.AllowedUsers) == 0 && len(c.AllowedGroups) == 0 {
		return errors.New("allowed_users ou allowed_groups est obligatoire")
	}
	if slices.Contains(c.AllowedUsers, "") || slices.Contains(c.AllowedGroups, "") {
		return errors.New("allowed_users et allowed_groups ne peuvent pas contenir de valeur vide")
	}
	u, err := url.Parse(c.RedirectURL)
	if err != nil || u.Host == "" || u.Path != "/oidc/callback" {
		return errors.New("redirect_url doit être de la forme https://…/oidc/callback")
	}
	if c.Name == "" {
		c.Name = "OIDC"
	}
	return nil
}

func (c *OIDC) allows(user string, groups []string) bool {
	if user != "" && slices.Contains(c.AllowedUsers, user) {
		return true
	}
	return slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(c.AllowedGroups, g) })
}

// oidcLogin dialogue avec le fournisseur. La découverte se fait à la première
// connexion : IDSLite démarre même si le fournisseur est arrêté.
type oidcLogin struct {
	cfg    *OIDC
	client *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
	oauth    *oauth2.Config
}

func newOIDCLogin(cfg *OIDC) *oidcLogin {
	return &oidcLogin{cfg: cfg, client: &http.Client{Timeout: oidcTimeout}}
}

func (o *oidcLogin) discover() (*oidc.Provider, *oauth2.Config, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, o.oauth, nil
	}
	// Le fournisseur garde ce contexte pour relire ses clés : il ne doit pas expirer.
	p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), o.client), o.cfg.Issuer)
	if err != nil {
		return nil, nil, err
	}
	var meta struct {
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := p.Claims(&meta); err != nil {
		return nil, nil, err
	}
	endpoint := p.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if len(meta.Methods) > 0 && !slices.Contains(meta.Methods, "client_secret_basic") {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	o.provider = p
	o.oauth = &oauth2.Config{ClientID: o.cfg.ClientID, ClientSecret: o.cfg.ClientSecret, Endpoint: endpoint,
		RedirectURL: o.cfg.RedirectURL, Scopes: []string{oidc.ScopeOpenID, "profile", "groups"}}
	return o.provider, o.oauth, nil
}

// pending est une connexion commencée, gardée dans un cookie du navigateur :
// le retour n'est accepté que dans le navigateur qui a demandé la connexion.
type pending struct{ state, nonce, verifier string }

func (p pending) String() string { return p.state + "." + p.nonce + "." + p.verifier }

func parsePending(s string) (pending, bool) {
	f := strings.Split(s, ".")
	if len(f) != 3 || f[0] == "" || f[1] == "" || f[2] == "" {
		return pending{}, false
	}
	return pending{f[0], f[1], f[2]}, true
}

func (o *oidcLogin) begin() (string, pending, error) {
	_, conf, err := o.discover()
	if err != nil {
		return "", pending{}, err
	}
	p := pending{rand.Text(), rand.Text(), oauth2.GenerateVerifier()}
	return conf.AuthCodeURL(p.state, oidc.Nonce(p.nonce), oauth2.S256ChallengeOption(p.verifier)), p, nil
}

var errNotAllowed = errors.New("ce compte n'est pas autorisé")

// finish échange le code et renvoie le nom du compte s'il est autorisé.
func (o *oidcLogin) finish(ctx context.Context, p pending, query url.Values) (string, error) {
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(p.state)) != 1 {
		return "", errors.New("state inattendu")
	}
	if e := query.Get("error"); e != "" {
		return "", fmt.Errorf("refus du fournisseur : %.100q", e)
	}
	provider, conf, err := o.discover()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, o.client), 2*oidcTimeout)
	defer cancel()
	token, err := conf.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(p.verifier))
	if err != nil {
		return "", fmt.Errorf("échange du code : %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("réponse sans id_token")
	}
	id, err := provider.Verifier(&oidc.Config{ClientID: o.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", fmt.Errorf("id_token : %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(p.nonce)) != 1 {
		return "", errors.New("nonce inattendu")
	}
	// Le nom et les groupes ne sont pas toujours dans l'id_token (Authelia) :
	// ils sont lus sur le point d'accès userinfo, pour le même sujet.
	info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		return "", fmt.Errorf("userinfo : %w", err)
	}
	if info.Subject != id.Subject {
		return "", errors.New("userinfo d'un autre sujet")
	}
	var claims struct {
		User   string   `json:"preferred_username"`
		Groups []string `json:"groups"`
	}
	if err := info.Claims(&claims); err != nil {
		return "", fmt.Errorf("userinfo : %w", err)
	}
	if !o.cfg.allows(claims.User, claims.Groups) {
		return claims.User, errNotAllowed
	}
	return claims.User, nil
}

const pendingCookie = cookie + "-oidc"

func setPending(w http.ResponseWriter, r *http.Request, value string, age int) {
	// Lax : le retour vient souvent d'un autre site, un cookie Strict ne serait pas envoyé.
	http.SetCookie(w, &http.Cookie{Name: pendingCookie, Value: value, Path: "/", MaxAge: age, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: r.Header.Get("X-Forwarded-Proto") == "https"})
}

func (s *Server) oidcBegin(w http.ResponseWriter, r *http.Request) {
	to, p, err := s.oidc.begin()
	if err != nil {
		slog.Error("fournisseur OIDC indisponible", "err", err)
		s.loginPage(w, http.StatusBadGateway, s.OIDC.Name+" est injoignable.")
		return
	}
	setPending(w, r, p.String(), int(oidcLoginTTL.Seconds()))
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(pendingCookie)
	setPending(w, r, "", -1)
	var p pending
	ok := err == nil
	if ok {
		p, ok = parsePending(c.Value)
	}
	if !ok {
		s.loginPage(w, http.StatusBadRequest, "Connexion expirée, recommencer.")
		return
	}
	user, err := s.oidc.finish(r.Context(), p, r.URL.Query())
	if err != nil {
		slog.Warn("connexion OIDC refusée", "ip", visitor(r), "compte", user, "err", err)
		if errors.Is(err, errNotAllowed) {
			s.Login(visitor(r), false)
			s.loginPage(w, http.StatusForbidden, "Ce compte n'est pas autorisé.")
			return
		}
		s.loginPage(w, http.StatusUnauthorized, "La connexion avec "+s.OIDC.Name+" a échoué.")
		return
	}
	slog.Info("connexion OIDC", "ip", visitor(r), "compte", user)
	s.Login(visitor(r), true)
	s.newSession(w, r)
	// Une redirection garderait l'origine externe et le cookie Strict ne serait pas
	// envoyé : la page intermédiaire fait repartir la navigation de ce site.
	asset(w, "continue.html", "text/html")
}
