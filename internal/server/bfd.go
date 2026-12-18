package server

import "net/http"

// stateBFD reports the BFD sessions.
func (s *Server) stateBFD(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.engine.BFDState())
}
