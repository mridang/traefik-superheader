package internal

import (
	"strings"

	"github.com/http-wasm/http-wasm-guest-tinygo/handler"
	"github.com/http-wasm/http-wasm-guest-tinygo/handler/api"

	"github.com/mridang/traefik-superheader/config"
)

// logMessage warns through the Traefik host log that a configured header value is not valid.
func logMessage(headerKey string, headerValue string) {
	handler.Host.Log(api.LogLevelWarn,
		"Warning: Incorrect configuration for header '"+headerKey+
			"'. '"+headerValue+
			"' is not a valid value. See https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"+headerKey)
}

// AddSecureHeaders sets the security headers on resp as configured in config.
// Values are case-insensitive. "on" applies the recommended value, "off" skips
// the header, and a valid header value is used as given. Any other value logs a
// warning and the header is not set.
//
//nolint:cyclop,funlen,goconst // The function body requires complex validation, so cyclop is suppressed here.
func AddSecureHeaders(cfg *config.Config, resp api.Response) {
	h := resp.Headers()

	xf := strings.ToLower(cfg.XFrameOptions)
	xd := strings.ToLower(cfg.XDnsPrefetchControl)
	xc := strings.ToLower(cfg.XContentTypeOptions)
	st := strings.ToLower(cfg.StrictTransportSecurity)
	rp := strings.ToLower(cfg.ReferrerPolicy)
	xs := strings.ToLower(cfg.XXssProtection)
	coop := strings.ToLower(cfg.CrossOriginOpenerPolicy)
	coep := strings.ToLower(cfg.CrossOriginEmbedderPolicy)
	corp := strings.ToLower(cfg.CrossOriginResourcePolicy)
	oac := strings.ToLower(cfg.OriginAgentCluster)
	xpcdp := strings.ToLower(cfg.XPermittedCrossDomainPolicies)

	// X-Frame-Options
	switch xf {
	case Enabled:
		h.Set(XFrameOptions, "deny")
	case "deny", "sameorigin":
		h.Set(XFrameOptions, xf)
	case Disabled:
		// skip
	default:
		logMessage(XFrameOptions, cfg.XFrameOptions)
	}

	// X-DNS-Prefetch-Control
	switch xd {
	case Enabled, Disabled:
		h.Set(XDnsPrefetchControl, xd)
	default:
		logMessage(XDnsPrefetchControl, cfg.XDnsPrefetchControl)
	}

	// X-Content-Type-Options
	switch xc {
	case Enabled:
		h.Set(XContentTypeOptions, "nosniff")
	case Disabled:
		// skip
	default:
		logMessage(XContentTypeOptions, cfg.XContentTypeOptions)
	}

	// Strict-Transport-Security
	switch st {
	case Enabled:
		h.Set(StrictTransportSecurity, "max-age=31536000; includesubdomains")
	case Disabled:
		// skip
	default:
		logMessage(StrictTransportSecurity, cfg.StrictTransportSecurity)
	}

	// Referrer-Policy
	switch rp {
	case Enabled:
		h.Set(ReferrerPolicy, "no-referrer")
	case
		"no-referrer", "no-referrer-when-downgrade", "origin",
		"origin-when-cross-origin", "same-origin",
		"strict-origin", "strict-origin-when-cross-origin",
		"unsafe-url":
		h.Set(ReferrerPolicy, rp)
	case Disabled:
		// skip
	default:
		logMessage(ReferrerPolicy, cfg.ReferrerPolicy)
	}

	// X-XSS-Protection
	switch xs {
	case Enabled:
		h.Set(XXssProtection, "1")
	case "block":
		h.Set(XXssProtection, "1; mode=block")
	case Disabled:
		// skip
	default:
		logMessage(XXssProtection, cfg.XXssProtection)
	}

	// COOP
	switch coop {
	case Enabled:
		h.Set(CrossOriginOpenerPolicy, "same-origin")
	case "unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups":
		h.Set(CrossOriginOpenerPolicy, coop)
	case Disabled:
	default:
		logMessage(CrossOriginOpenerPolicy, cfg.CrossOriginOpenerPolicy)
	}

	// COEP
	switch coep {
	case Enabled:
		h.Set(CrossOriginEmbedderPolicy, "require-corp")
	case "unsafe-none", "require-corp", "credentialless":
		h.Set(CrossOriginEmbedderPolicy, coep)
	case Disabled:
	default:
		logMessage(CrossOriginEmbedderPolicy, cfg.CrossOriginEmbedderPolicy)
	}

	// CORP
	switch corp {
	case Enabled:
		h.Set(CrossOriginResourcePolicy, "same-origin")
	case "same-origin", "same-site", "cross-origin":
		h.Set(CrossOriginResourcePolicy, corp)
	case Disabled:
	default:
		logMessage(CrossOriginResourcePolicy, cfg.CrossOriginResourcePolicy)
	}

	// Origin-Agent-Cluster
	switch oac {
	case Enabled:
		h.Set(OriginAgentCluster, "?1")
	case Disabled:
	default:
		logMessage(OriginAgentCluster, cfg.OriginAgentCluster)
	}

	// X-Permitted-Cross-Domain-Policies
	switch xpcdp {
	case Enabled:
		h.Set(XPermittedCrossDomainPolicies, "none")
	case "none", "master-only", "by-content-type", "by-ftp-filename", "all", "none-this-response":
		h.Set(XPermittedCrossDomainPolicies, xpcdp)
	case Disabled:
	default:
		logMessage(XPermittedCrossDomainPolicies, cfg.XPermittedCrossDomainPolicies)
	}
}
