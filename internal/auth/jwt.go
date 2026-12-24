package auth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	jwtmiddleware "github.com/auth0/go-jwt-middleware/v2"
	"github.com/auth0/go-jwt-middleware/v2/jwks"
	"github.com/auth0/go-jwt-middleware/v2/validator"
)

var ErrInvalidClaims = errors.New("auth: invalid identity claims")

type JWTClaims struct {
	OID      string `json:"oid"`
	AuthTime int64  `json:"auth_time"`
}

func (c *JWTClaims) Validate(context.Context) error {
	if c.OID == "" {
		return ErrInvalidClaims
	}
	return nil
}

type JWTConfig struct {
	Issuer    string
	Audience  string
	JWKSURL   string
	ClockSkew time.Duration
}

func NewJWTMiddleware(cfg JWTConfig) (*jwtmiddleware.JWTMiddleware, error) {
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Scheme == "" || issuer.Host == "" {
		return nil, ErrInvalidClaims
	}
	jwksURL, err := url.Parse(cfg.JWKSURL)
	if err != nil || jwksURL.Scheme == "" || jwksURL.Host == "" {
		return nil, ErrInvalidClaims
	}
	provider := jwks.NewProvider(issuer, jwks.WithCustomJWKSURI(jwksURL))
	tokenValidator, err := validator.New(
		provider.KeyFunc,
		validator.RS256,
		cfg.Issuer,
		[]string{cfg.Audience},
		validator.WithCustomClaims(func() validator.CustomClaims { return &JWTClaims{} }),
		validator.WithAllowedClockSkew(cfg.ClockSkew),
	)
	if err != nil {
		return nil, err
	}
	middleware := jwtmiddleware.New(tokenValidator.ValidateToken,
		jwtmiddleware.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"about:blank","title":"Unauthorized","status":401,"detail":"invalid or missing authentication token"}`))
		}),
	)
	return middleware, nil
}

func IdentityFromContext(ctx context.Context) (Identity, *JWTClaims, bool) {
	raw := ctx.Value(jwtmiddleware.ContextKey{})
	claims, ok := raw.(*validator.ValidatedClaims)
	if !ok {
		return Identity{}, nil, false
	}
	custom, ok := claims.CustomClaims.(*JWTClaims)
	if !ok {
		return Identity{}, nil, false
	}
	return Identity{Issuer: claims.RegisteredClaims.Issuer, Subject: claims.RegisteredClaims.Subject}, custom, true
}
