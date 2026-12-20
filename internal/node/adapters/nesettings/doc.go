// Package nesettings is the driven adapter implementing the node core's
// Router port for the iOS Network Extension. It renders a RouterConfig
// into the settings JSON the Swift provider turns into
// NEPacketTunnelNetworkSettings, hands it to an Applier (nebridge, over
// the C ABI's apply_settings and lc_settings_done) and passes the utun fd
// the apply returns to Options.OnTUN (nebridge points it at fdtun.Attach:
// adapters do not import each other). SetDNS adds the MagicDNS
// resolver's settings (the dns object; nebridge feeds it from the
// resolver's dns.OSConfigurator calls), applied with the latest config.
//
// Retry is this package's, not the core's: the core's Reconciler does not
// call Set again for an unchanged config, so after a failed, timed-out or
// unconfirmed apply a timer re-applies the latest config (1 s doubling to
// 30 s) until it succeeds or a changed config replaces it.
//
// Layer: node adapter. Imports: node/core, kernel/**, platform/clock,
// stdlib. It never imports another adapter and has no build tag.
package nesettings
