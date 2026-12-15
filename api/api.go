// Package api lists the functions that the plugin exposes to Traefik.
package api

// HandleRequest is exported as handle_request.
func HandleRequest() uint32 { panic(0) }

// HandleResponse is exported as handle_response.
func HandleResponse(_ uint64, _ uint32) { panic(0) }
