// Package internal holds the header logic of the superheader Traefik plugin.
package internal

// Config is the plugin configuration that Traefik passes as JSON. Each field
// controls one response header: "on" applies the recommended value, "off"
// leaves the header alone, and some fields also accept a specific header
// value (see ApplySecureHeaders). RemovePoweredBy set to "on" strips headers
// that disclose server details.
type Config struct {
	XFrameOptions                 string `json:"x-frame-options,omitempty"`
	XDnsPrefetchControl           string `json:"x-dns-prefetch-control,omitempty"`
	XContentTypeOptions           string `json:"x-content-type-options,omitempty"`
	StrictTransportSecurity       string `json:"strict-transport-security,omitempty"`
	ReferrerPolicy                string `json:"referrer-policy,omitempty"`
	XXssProtection                string `json:"x-xss-protection,omitempty"`
	CrossOriginOpenerPolicy       string `json:"cross-origin-opener-policy,omitempty"`
	CrossOriginEmbedderPolicy     string `json:"cross-origin-embedder-policy,omitempty"`
	CrossOriginResourcePolicy     string `json:"cross-origin-resource-policy,omitempty"`
	XPermittedCrossDomainPolicies string `json:"x-permitted-cross-domain-policies,omitempty"`
	RemovePoweredBy               bool   `json:"remove-powered-by,omitempty"`
}
