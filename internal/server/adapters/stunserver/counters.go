package stunserver

// Counters returns Stats by field name, for a reader that cannot import
// this package (the server CLI's stats line).
func (s *Server) Counters() map[string]uint64 {
	n := s.Stats()
	return map[string]uint64{"Answered": n.Answered, "Ignored": n.Ignored, "ReadErrors": n.ReadErrors, "WriteErrors": n.WriteErrors}
}
