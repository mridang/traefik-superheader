// Package api lists the functions that the plugin exposes to Traefik.
package api

// HandleRequest is exported as handle_request.
func HandleRequest() uint64 { panic(0) }

// HandleResponse is exported as handle_response.
func HandleResponse(reqCtx uint32, isError uint32) { panic(0) }

// Ping is new.
func Ping() {}
