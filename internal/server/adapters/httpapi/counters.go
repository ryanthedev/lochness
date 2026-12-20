package httpapi

// Counters returns Stats by field name, for a reader that cannot import
// this package (the server CLI's stats line).
func (s *Server) Counters() map[string]uint64 {
	n := s.Stats()
	return map[string]uint64{
		"RateLimited": n.RateLimited, "BadUpgrade": n.BadUpgrade, "BadHandshake": n.BadHandshake,
		"ConnCapRefused": n.ConnCapRefused, "BadRequest": n.BadRequest, "BadVersion": n.BadVersion,
		"UnknownRoute": n.UnknownRoute, "NotAuthorized": n.NotAuthorized, "StreamLimited": n.StreamLimited,
		"PoolExhausted": n.PoolExhausted, "NoDiscoKey": n.NoDiscoKey, "HandshakeFailed": n.HandshakeFailed,
	}
}
