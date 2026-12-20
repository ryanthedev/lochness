// lc_status JSON as Go marshals it (nebridge status, generated 2026-11-24
// from nebridge.status + localapi.Status with these values).
enum Golden {
    static let pinned = "mkey:1111111111111111111111111111111111111111111111111111111111111111"
    static let offered = "mkey:2222222222222222222222222222222222222222222222222222222222222222"

    static let running = #"{"v":1,"backend_state":"Running","server_url":"http://192.168.1.10:8080","server_key":"mkey:1111111111111111111111111111111111111111111111111111111111111111","self":{"id":3,"name":"phone","node_key":"nodekey:0000000000000000000000000000000000000000000000000000000000000000","addresses":["100.64.0.5/32"]},"peers":[{"id":1,"name":"mac","node_key":"nodekey:0000000000000000000000000000000000000000000000000000000000000000","addresses":["100.64.0.1/32"],"online":true,"path":{"kind":"direct","addr":"192.168.1.2:41641"}},{"id":2,"name":"linux","node_key":"nodekey:0000000000000000000000000000000000000000000000000000000000000000","addresses":["100.64.0.2/32"],"path":{"kind":"derp","region":1}}],"bridge":{"handle":1,"server_url":"http://192.168.1.10:8080","sleeping":false,"link_changes":0,"wakes":0,"settings_applied":true,"settings_unconfirmed":false,"tun_attached":true,"tun_dropped":0,"rebinds":0,"goroutines":40,"heap_bytes":2800000,"forget_done":false,"staged_flushes":0,"staged_budget":64,"pool_cap":1024,"pool_headroom":243}}"#

    static let keyWarning = "the server at http://192.168.1.10:8080 now offers key mkey:2222222222222222222222222222222222222222222222222222222222222222, but this node pinned mkey:1111111111111111111111111111111111111111111111111111111111111111: the new key is refused and the pinned one retried; if the server's key really changed, supply the new key explicitly"

    static let keyChange = #"{"v":1,"backend_state":"Starting","server_url":"http://192.168.1.10:8080","server_key":"mkey:1111111111111111111111111111111111111111111111111111111111111111","offered_server_key":"mkey:2222222222222222222222222222222222222222222222222222222222222222","warning":"the server at http://192.168.1.10:8080 now offers key mkey:2222222222222222222222222222222222222222222222222222222222222222, but this node pinned mkey:1111111111111111111111111111111111111111111111111111111111111111: the new key is refused and the pinned one retried; if the server's key really changed, supply the new key explicitly","bridge":{"handle":2,"server_url":"http://192.168.1.10:8080","sleeping":false,"link_changes":0,"wakes":0,"settings_applied":false,"settings_unconfirmed":false,"tun_attached":false,"tun_dropped":0,"rebinds":0,"goroutines":0,"heap_bytes":0,"forget_done":false,"staged_flushes":0,"staged_budget":0,"pool_cap":0,"pool_headroom":0}}"#

    /// A stopped status with a start error of kind (and forget_done).
    static func startError(_ kind: String, message: String = "m", forgetDone: Bool = true) -> String {
        #"{"v":1,"backend_state":"Stopped","bridge":{"handle":3,"server_url":"http://x","sleeping":false,"link_changes":0,"wakes":0,"settings_applied":false,"settings_unconfirmed":false,"tun_attached":false,"tun_dropped":0,"rebinds":0,"goroutines":0,"heap_bytes":0,"start_error":{"kind":"\#(kind)","message":"\#(message)"},"forget_done":\#(forgetDone),"staged_flushes":0,"staged_budget":0,"pool_cap":0,"pool_headroom":0}}"#
    }

    /// A status in a backend state with bridge flags.
    static func state(_ st: String, warning: String? = nil, attached: Bool = false, applied: Bool = false,
                      unconfirmed: Bool = false, forgetDone: Bool = false, selfID: Int = 0, lastError: String? = nil) -> String {
        var s = #"{"v":1,"backend_state":"\#(st)""#
        if let warning { s += #","warning":"\#(warning)""# }
        if let lastError { s += #","last_error":"\#(lastError)""# }
        if selfID != 0 { s += #","self":{"id":\#(selfID),"name":"phone","node_key":"nodekey:00","addresses":["100.64.0.5/32"]}"# }
        s += #","bridge":{"handle":1,"tun_attached":\#(attached),"settings_applied":\#(applied),"settings_unconfirmed":\#(unconfirmed),"forget_done":\#(forgetDone)}}"#
        return s
    }
}
