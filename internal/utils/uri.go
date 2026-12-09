package utils

import (
	"net/http"
	"regexp"
	"strings"
)

// ValidateClientRedirectURI checks a requested redirect_uri against registered URIs.
// Exact matches always succeed. Registered URIs may also contain '*' as a single
// path-segment wildcard (e.g. https://suite/test/a/*/callback for OIDF aliases).
func ValidateClientRedirectURI(requestedURI string, registeredURIs []string) bool {
	for _, registeredURI := range registeredURIs {
		if requestedURI == registeredURI {
			return true
		}
		if strings.Contains(registeredURI, "*") && matchRedirectWildcard(registeredURI, requestedURI) {
			return true
		}
	}
	return false
}

func matchRedirectWildcard(pattern, requested string) bool {
	// Escape everything, then turn each literal \* back into a single-segment match.
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `[^/]+`) + "$"
	matched, err := regexp.MatchString(re, requested)
	return err == nil && matched
}

// GetRequestBaseURL determines the base URL from the HTTP request, considering proxy headers
func GetRequestBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}

	// Check for proxy headers
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	}

	host := r.Host
	if forwarded := r.Header.Get("X-Forwarded-Host"); forwarded != "" {
		host = forwarded
	}

	port := r.Header.Get("X-Forwarded-Port")

	// Build the base URL
	if port != "" && port != "80" && port != "443" {
		return scheme + "://" + host + ":" + port
	}

	return scheme + "://" + host
}

// NormalizeRedirectURI converts a relative URI to an absolute URI using the base URL.
// If the URI is already absolute, it is returned unchanged.
func NormalizeRedirectURI(baseURL, uri string) string {
	if uri == "" {
		return ""
	}
	if strings.HasPrefix(uri, "/") {
		return strings.TrimRight(baseURL, "/") + uri
	}
	if !strings.Contains(uri, "://") {
		return baseURL + "/" + strings.TrimLeft(uri, "/")
	}
	return uri
}
