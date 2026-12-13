// Package api lists the functions that the plugin exposes to Traefik.
package api

// HandleRequest is exported as handle_request.
func HandleRequest() uint64 { panic(0) }

// HandleResponse is exported as handle_response.
func HandleResponse(_ uint32, _ uint32) { panic(0) }

// ci proof control comment
