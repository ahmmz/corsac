// Package host defines stored host records and SSH scan facts.
package host

type Record struct {
	Address          string `db:"address"`
	ProxyScope       string `db:"proxy_scope"`
	Version          string
	Fingerprint      string
	Hostname         string
	OSRelease        string `db:"os_release"`
	SeenFirst        string `db:"seen_first"`
	SeenLast         string `db:"seen_last"`
	IsHoneypot       bool   `db:"is_honeypot"`
	DiscoverySources string `db:"discovery_sources"`
}

type Scan struct {
	Address     string
	ProxyScope  string
	Version     string
	Fingerprint string
	IsHoneypot  bool
}
