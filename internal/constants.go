package internal

// Header names the plugin sets, plus the Enabled and Disabled values that the
// Config fields accept.
const (
	XFrameOptions                 = "X-Frame-Options"
	XDnsPrefetchControl           = "X-DNS-Prefetch-Control"
	XContentTypeOptions           = "X-Content-Type-Options"
	StrictTransportSecurity       = "Strict-Transport-Security"
	ReferrerPolicy                = "Referrer-Policy"
	XXssProtection                = "X-XSS-Protection"
	CrossOriginOpenerPolicy       = "Cross-Origin-Opener-Policy"
	CrossOriginEmbedderPolicy     = "Cross-Origin-Embedder-Policy"
	CrossOriginResourcePolicy     = "Cross-Origin-Resource-Policy"
	OriginAgentCluster            = "Origin-Agent-Cluster"
	XPermittedCrossDomainPolicies = "X-Permitted-Cross-Domain-Policies"
	ServerTiming                  = "Server-Timing"
	Enabled                       = "on"
	Disabled                      = "off"
	// Auto is new.
	Auto = "auto"
)
