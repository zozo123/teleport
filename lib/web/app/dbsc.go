// Teleport
// Copyright (C) 2026 Gravitational, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package app

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v3"
	josejwt "github.com/go-jose/go-jose/v3/jwt"
	"github.com/gravitational/trace"
	"github.com/julienschmidt/httprouter"

	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/jwt"
)

const (
	// secureSessionRegistrationHeader is the header that triggers DBSC registration in the browser.
	secureSessionRegistrationHeader = "Secure-Session-Registration"
	// secureSessionResponseHeader is the header containing the browser's signed JWT.
	secureSessionResponseHeader = "Secure-Session-Response"
	// dbscCookieMaxAge is the short-lived cookie max age when DBSC is active.
	dbscCookieMaxAge = 5 * time.Minute
)

// dbscClaims represents the claims in a DBSC response JWT from the browser.
type dbscClaims struct {
	josejwt.Claims
	// Key is the browser's public key in JWK format.
	Key *jose.JSONWebKey `json:"key"`
}

// dbscSessionConfig is the JSON response returned after successful DBSC registration.
type dbscSessionConfig struct {
	SessionIdentifier string           `json:"session_identifier"`
	RefreshURL        string           `json:"refresh_url"`
	Scope             dbscScope        `json:"scope"`
	Credentials       []dbscCredential `json:"credentials"`
}

// dbscScope defines which resources are covered by the DBSC session.
type dbscScope struct {
	IncludeSite bool `json:"include_site"`
}

// dbscCredential describes a cookie protected by DBSC.
type dbscCredential struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Attributes string `json:"attributes"`
}

// handleDBSCRegistration handles DBSC registration from the browser.
// The browser POSTs a signed JWT proving possession of the private key.
func (h *Handler) handleDBSCRegistration(w http.ResponseWriter, r *http.Request, p httprouter.Params) error {
	ctx := r.Context()

	// Get session ID from cookie.
	cookie, err := r.Cookie(CookieName)
	if err != nil {
		return trace.AccessDenied("missing session cookie")
	}

	// Fetch the session.
	ws, err := h.getAppSessionFromAccessPoint(ctx, cookie.Value)
	if err != nil {
		return trace.Wrap(err)
	}

	// Get the browser's signed JWT from the header.
	responseJWT := r.Header.Get(secureSessionResponseHeader)
	if responseJWT == "" {
		return trace.BadParameter("missing %s header", secureSessionResponseHeader)
	}

	// Parse and verify the browser's JWT.
	publicKey, err := h.verifyDBSCResponse(ctx, responseJWT, ws.GetName(), h.dbscRequestURL(r))
	if err != nil {
		return trace.Wrap(err)
	}

	// Store the public key on the session.
	if err := h.c.AuthClient.SetAppSessionDBSCPublicKey(ctx, ws.GetName(), publicKey); err != nil {
		return trace.Wrap(err)
	}

	// Re-issue the cookie with a short TTL now that DBSC is active.
	setAppSessionCookie(w, cookie.Value, dbscCookieMaxAge)

	// Return session configuration to the browser.
	config := dbscSessionConfig{
		SessionIdentifier: ws.GetName(),
		RefreshURL:        "/x-teleport-dbsc/refresh",
		Scope: dbscScope{
			IncludeSite: true,
		},
		Credentials: []dbscCredential{
			{
				Type:       "cookie",
				Name:       CookieName,
				Attributes: "Path=/; HttpOnly; Secure; SameSite=None",
			},
		},
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(config); err != nil {
		return trace.Wrap(err)
	}
	return nil
}

// verifyDBSCResponse parses and verifies the browser's DBSC response JWT.
// It verifies our challenge, verifies the browser's signature, and returns the public key.
func (h *Handler) verifyDBSCResponse(ctx context.Context, rawJWT string, sessionID string, audience string) ([]byte, error) {
	// parse the JWT without verification first to extract the public key
	tok, err := josejwt.ParseSigned(rawJWT)
	if err != nil {
		return nil, trace.Wrap(err, "parsing DBSC response JWT")
	}
	if err := validateDBSCProofHeader(tok); err != nil {
		return nil, trace.Wrap(err)
	}

	// read the key before verification so we can use it to verify the signature
	var claims dbscClaims
	if err := tok.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil, trace.Wrap(err, "extracting DBSC claims")
	}

	if claims.Key == nil {
		return nil, trace.BadParameter("missing key claim in DBSC response")
	}

	// verify the response was signed by the private key for that key
	publicKey := claims.Key.Public()
	if err := tok.Claims(publicKey, &claims); err != nil {
		return nil, trace.Wrap(err, "verifying DBSC response signature")
	}

	if !claims.Audience.Contains(audience) {
		return nil, trace.BadParameter("invalid aud claim %v in DBSC response", claims.Audience)
	}
	if claims.IssuedAt == nil {
		return nil, trace.BadParameter("missing iat claim in DBSC response")
	}

	// the browser puts our original challenge in jti
	if claims.ID == "" {
		return nil, trace.BadParameter("missing jti claim (challenge) in DBSC response")
	}

	// make sure the challenge came from this cluster
	if err := h.verifyDBSCChallenge(ctx, claims.ID, sessionID); err != nil {
		return nil, trace.Wrap(err, "verifying DBSC challenge")
	}

	// store the public key as jwk json
	publicKeyJSON, err := json.Marshal(publicKey)
	if err != nil {
		return nil, trace.Wrap(err, "serializing public key")
	}

	return publicKeyJSON, nil
}

// verifyDBSCChallenge verifies that the challenge was signed by this cluster.
func (h *Handler) verifyDBSCChallenge(ctx context.Context, challenge string, sessionID string) error {
	// Get the JWT CA to verify the challenge signature.
	ca, err := h.c.AccessPoint.GetCertAuthority(ctx, types.CertAuthID{
		Type:       types.JWTSigner,
		DomainName: h.clusterName,
	}, false /* loadKeys */)
	if err != nil {
		return trace.Wrap(err, "getting JWT CA")
	}

	// Get the public keys from the CA.
	keyPairs := ca.GetTrustedJWTKeyPairs()
	if len(keyPairs) == 0 {
		return trace.BadParameter("no JWT keys found in CA")
	}

	// Try each public key until one verifies the challenge.
	var lastErr error
	for _, kp := range keyPairs {
		jwtKey, err := h.parseJWTPublicKey(kp.PublicKey)
		if err != nil {
			lastErr = err
			continue
		}

		err = jwtKey.VerifyDBSCChallenge(jwt.DBSCChallengeVerifyParams{
			RawToken:  challenge,
			SessionID: sessionID,
		})
		if err == nil {
			return nil // Challenge verified successfully
		}
		lastErr = err
	}

	return trace.Wrap(lastErr, "challenge verification failed")
}

// parseJWTPublicKey parses a PEM-encoded public key and returns a jwt.Key for verification.
func (h *Handler) parseJWTPublicKey(publicKeyPEM []byte) (*jwt.Key, error) {
	block, _ := pem.Decode(publicKeyPEM)
	if block == nil {
		return nil, trace.BadParameter("failed to decode PEM block")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, trace.Wrap(err, "parsing public key")
	}

	key, err := jwt.New(&jwt.Config{
		Clock:       h.c.Clock,
		PublicKey:   pub,
		ClusterName: h.clusterName,
	})
	if err != nil {
		return nil, trace.Wrap(err, "creating JWT key")
	}

	return key, nil
}

// handleDBSCRefresh handles DBSC session refresh requests.
func (h *Handler) handleDBSCRefresh(w http.ResponseWriter, r *http.Request, p httprouter.Params) error {
	return trace.NotImplemented("DBSC refresh not yet implemented")
}

func validateDBSCProofHeader(tok *josejwt.JSONWebToken) error {
	if len(tok.Headers) != 1 {
		return trace.BadParameter("invalid DBSC response JWT header count")
	}

	header := tok.Headers[0]
	if header.Algorithm != string(jose.ES256) && header.Algorithm != string(jose.RS256) {
		return trace.BadParameter("invalid DBSC response alg %q", header.Algorithm)
	}

	typ, ok := header.ExtraHeaders[jose.HeaderKey("typ")]
	if !ok {
		return trace.BadParameter("missing typ header in DBSC response")
	}
	typValue, ok := typ.(string)
	if !ok || typValue != "dbsc+jwt" {
		return trace.BadParameter("invalid typ header %v in DBSC response", typ)
	}

	return nil
}

func (h *Handler) dbscRequestURL(r *http.Request) string {
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}

	u := url.URL{
		Scheme:   scheme,
		Host:     r.Host,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
	}
	return u.String()
}

// setDBSCRegistrationHeader sets the Secure-Session-Registration header to trigger
// DBSC registration in the browser.
func (h *Handler) setDBSCRegistrationHeader(ctx context.Context, w http.ResponseWriter, sessionID string) error {
	// Generate a signed challenge for the browser.
	challenge, err := h.signDBSCChallenge(ctx, sessionID)
	if err != nil {
		return trace.Wrap(err)
	}

	// Format: (ES256); path="/x-teleport-dbsc"; challenge="<challenge>"
	headerValue := fmt.Sprintf(`(ES256); path="/x-teleport-dbsc"; challenge="%s"`, challenge)
	w.Header().Set(secureSessionRegistrationHeader, headerValue)
	return nil
}

// signDBSCChallenge creates a signed challenge.
func (h *Handler) signDBSCChallenge(ctx context.Context, sessionID string) (string, error) {
	challenge, err := h.c.AuthClient.SignDBSCChallenge(ctx, sessionID)
	if err != nil {
		return "", trace.Wrap(err)
	}
	return challenge, nil
}
