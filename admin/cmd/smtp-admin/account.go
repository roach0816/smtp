package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// The Account dialog reads the caller's own session from this endpoint each
// time it opens. It reports only what the server actually holds for that
// session and never a token, session ID, CSRF value, or password hash.
const (
	sessionInfoPath     = "/auth/session"
	administratorRole   = "Administrator"
	maxTrustedProxyHops = 10
	accountSecretLookup = 3 * time.Second
)

// trustedProxyHops is how many reverse proxies sit between clients and this
// server, from TRUSTED_PROXY_HOPS. The default, 0, matches the chart: the admin
// Service is a LoadBalancer with externalTrafficPolicy Local, so the TCP peer
// is already the client and X-Forwarded-For is ignored.
var trustedProxyHops int

func parseTrustedProxyHops(value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	hops, err := strconv.Atoi(value)
	if err != nil || hops < 0 || hops > maxTrustedProxyHops {
		return 0, fmt.Errorf("%q is not a whole number from 0 to %d", value, maxTrustedProxyHops)
	}
	return hops, nil
}

// clientAddress returns the client's IP address. With hops trusted proxies in
// front, each proxy appends the address it received the request from to
// X-Forwarded-For, so the client is the hops-th entry counted from the right.
// Entries further left were supplied by the client and are never trusted. If
// the header has fewer entries than expected, or the chosen entry is not an
// address, the TCP peer is used instead.
func clientAddress(r *http.Request, hops int) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if hops <= 0 {
		return peer
	}
	var chain []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, entry := range strings.Split(header, ",") {
			chain = append(chain, strings.TrimSpace(entry))
		}
	}
	if len(chain) < hops {
		return peer
	}
	if address := forwardedIP(chain[len(chain)-hops]); address != "" {
		return address
	}
	return peer
}

// forwardedIP accepts an IP address with or without a port ("192.0.2.1",
// "192.0.2.1:443", "[2001:db8::1]:443") and returns it in canonical form.
func forwardedIP(entry string) string {
	if ip := net.ParseIP(entry); ip != nil {
		return ip.String()
	}
	if host, _, err := net.SplitHostPort(entry); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
	}
	return ""
}

type sessionInfoResponse struct {
	Username        string   `json:"username"`
	Role            string   `json:"role"`
	Email           *string  `json:"email"`
	AuthSource      string   `json:"auth_source"`
	ProviderName    *string  `json:"provider_name"`
	Groups          []string `json:"groups"`
	Protected       bool     `json:"protected"`
	CreatedAt       *string  `json:"created_at"`
	SignedInAt      *string  `json:"signed_in_at"`
	SessionEndsAt   *string  `json:"session_ends_at"`
	IdleTimeoutDays *int     `json:"idle_timeout_days"`
	AccessCheckedAt *string  `json:"access_checked_at"`
	RecheckMinutes  *int     `json:"recheck_minutes"`
	ClientIP        string   `json:"client_ip"`
	TimeZone        *string  `json:"time_zone"`
}

// sessionInfo describes the caller's own session, computed on each request.
//
// What this server enforces, and so what it reports:
//   - Every account that can sign in is a full administrator.
//   - A session lasts sessionLifetime from sign-in, with no idle timeout and no
//     extension, so session_ends_at is the session's own expiry.
//   - Provider group membership is checked at sign-in only; nothing re-checks
//     it with the provider later, so access_checked_at and recheck_minutes are
//     null.
//   - The local admin is the protected recovery account. Its "created" time is
//     when first-run setup created the auth Secret holding its password.
//     Accounts from the provider have no creation time here.
func (a *app) sessionInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	current, ok := a.sessions.fromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in"})
		return
	}
	id := current.Identity
	info := sessionInfoResponse{
		Username:   id.Username,
		Role:       administratorRole,
		AuthSource: id.Method,
		Groups:     []string{},
		ClientIP:   remoteHost(r),
		TimeZone:   appTimeZone(),
	}
	if !current.SignedIn.IsZero() {
		info.SignedInAt = timestamp(current.SignedIn)
	}
	if !current.Expires.IsZero() {
		info.SessionEndsAt = timestamp(current.Expires)
	}
	switch id.Method {
	case authMethodOIDC:
		info.ProviderName = optionalString(id.Provider)
		info.Email = optionalString(id.Email)
		info.Groups = append(info.Groups, id.Groups...)
	case authMethodLocal:
		info.Protected = id.Username == localAdminUsername
		if info.Protected {
			info.CreatedAt = a.localAdminCreated(r.Context())
		}
	}
	writeJSON(w, http.StatusOK, info)
}

func (a *app) localAdminCreated(parent context.Context) *string {
	if a.kube == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, accountSecretLookup)
	defer cancel()
	resource, err := a.kube.getSecretResource(ctx, a.authSecret)
	if err != nil {
		if !errors.Is(err, errNotFound) {
			log.Printf("account: could not read when the local admin was created: %v", err)
		}
		return nil
	}
	created, err := time.Parse(time.RFC3339, resource.Metadata.CreationTimestamp)
	if err != nil {
		return nil
	}
	return timestamp(created)
}

// appTimeZone is the zone chosen on the Configuration page. The chart passes
// it to this container as TZ, so it is also the zone of time.Local.
func appTimeZone() *string {
	name := strings.TrimPrefix(os.Getenv("TZ"), ":")
	if name == "" {
		return nil
	}
	if _, err := time.LoadLocation(name); err != nil {
		return nil
	}
	return &name
}

func timestamp(t time.Time) *string {
	value := t.In(time.Local).Format(time.RFC3339)
	return &value
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}
