package target

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestNewTargetCanonicalizesIdentity(t *testing.T) {
	target, err := New("2001:0db8::1", 2222, " edge ")
	if err != nil {
		t.Fatal(err)
	}
	if target.Address != "2001:db8::1" {
		t.Fatalf("unexpected canonical address: %q", target.Address)
	}
	if target.ScopeID != "edge" {
		t.Fatalf("unexpected scope: %q", target.ScopeID)
	}
	if target.HostPort() != "[2001:db8::1]:2222" {
		t.Fatalf("unexpected endpoint: %q", target.HostPort())
	}
}

func TestNewTargetCanonicalizesHostname(t *testing.T) {
	target, err := New("WWW.Example.COM.", 22, "local")
	if err != nil {
		t.Fatal(err)
	}
	if target.Address != "www.example.com" || target.HostPort() != "www.example.com:22" {
		t.Fatalf("unexpected canonical hostname target: %+v", target)
	}
}

func TestNewTargetRejectsInvalidIdentity(t *testing.T) {
	tests := []struct {
		name    string
		address string
		port    int
		scope   string
	}{
		{name: "empty address", port: 22, scope: "local"},
		{name: "address with port", address: "host:22", port: 22, scope: "local"},
		{name: "CIDR address", address: "192.0.2.0/24", port: 22, scope: "local"},
		{name: "empty hostname label", address: "host..example", port: 22, scope: "local"},
		{name: "leading hyphen", address: "-host.example", port: 22, scope: "local"},
		{name: "trailing hyphen", address: "host-.example", port: 22, scope: "local"},
		{name: "underscore", address: "bad_host.example", port: 22, scope: "local"},
		{name: "zero port", address: "host", scope: "local"},
		{name: "large port", address: "host", port: 65536, scope: "local"},
		{name: "empty scope", address: "host", port: 22},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.address, test.port, test.scope); err == nil {
				t.Fatal("NewTarget accepted invalid identity")
			}
		})
	}
}

func TestParseTargetSupportsIPv4AndIPv6Endpoints(t *testing.T) {
	tests := []struct {
		endpoint string
		address  string
		port     uint16
	}{
		{endpoint: "192.0.2.1:22", address: "192.0.2.1", port: 22},
		{endpoint: "[2001:db8::1]:2222", address: "2001:db8::1", port: 2222},
	}
	for _, test := range tests {
		target, err := Parse(test.endpoint, "local")
		if err != nil {
			t.Fatal(err)
		}
		if target.Address != test.address || target.Port != test.port {
			t.Fatalf("unexpected parsed target for %q: %+v", test.endpoint, target)
		}
	}
}

func TestEndpointLookupPatternSupportsBareIPv6(t *testing.T) {
	exact, pattern := EndpointLookupPattern("2001:0db8::1")
	if exact != "2001:0db8::1" || pattern != "[2001:db8::1]:%" {
		t.Fatalf("unexpected IPv6 lookup: exact=%q pattern=%q", exact, pattern)
	}

	exact, pattern = EndpointLookupPattern("[2001:db8::1]:2222")
	if exact != "[2001:db8::1]:2222" || pattern != "[2001:db8::1]:2222" {
		t.Fatalf("unexpected endpoint lookup: exact=%q pattern=%q", exact, pattern)
	}
}

func TestWalkEndpointsStreamsPortMajorAndDeduplicatesPorts(t *testing.T) {
	var got []Endpoint
	count, err := WalkEndpoints(
		context.Background(),
		[]string{"192.0.2.1", "192.0.2.2"},
		nil,
		[]int{22, 2222, 22},
		"edge",
		10,
		func(target Endpoint) error {
			got = append(got, target)
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []Endpoint{
		{Address: "192.0.2.1", Port: 22, ScopeID: "edge"},
		{Address: "192.0.2.2", Port: 22, ScopeID: "edge"},
		{Address: "192.0.2.1", Port: 2222, ScopeID: "edge"},
		{Address: "192.0.2.2", Port: 2222, ScopeID: "edge"},
	}
	if count != len(want) || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected target stream: count=%d got=%v want=%v", count, got, want)
	}
}

func TestWalkEndpointsDefaultsLocalScope(t *testing.T) {
	var got Endpoint
	_, err := WalkEndpoints(context.Background(), []string{"host.example"}, nil, []int{22}, "", 1, func(target Endpoint) error {
		got = target
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ScopeID != LocalScopeID {
		t.Fatalf("unexpected default scope: %q", got.ScopeID)
	}
}

func TestWalkEndpointsPropagatesYieldError(t *testing.T) {
	want := errors.New("stop")
	count, err := WalkEndpoints(context.Background(), []string{"192.0.2.0/30"}, nil, []int{22}, "local", 4, func(Endpoint) error {
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("expected yield error, got %v", err)
	}
	if count != 0 {
		t.Fatalf("counted %d targets whose delivery failed", count)
	}
}

func TestWalkEndpointsRejectsInvalidPorts(t *testing.T) {
	for _, ports := range [][]int{nil, {0}, {22, 65536}} {
		if _, err := WalkEndpoints(context.Background(), []string{"host.example"}, nil, ports, "local", 1, func(Endpoint) error {
			return nil
		}); err == nil {
			t.Fatalf("WalkEndpoints accepted invalid ports %v", ports)
		}
	}
}

func TestIsValidTarget(t *testing.T) {
	tests := []struct {
		target   string
		expected bool
	}{
		{"google.com", true},
		{"subdomain.example.local", true},
		{"my-awesome-server.internal", true},
		{"8.8.8.8", true},
		{"10.0.0.1", true},
		{"2001:db8::1", true},
		{"t.selectors.postContentSelecto", false},
		{"this.props.someValue", false},
		{"window.location.host", false},
		{"jQuery.fn.init", false},
		{"a6e35cfd-1a5e-4ced-91e4-ab0ffe0e0604.webp", false},
		{"index.html", false},
		{"style.css", false},
		{"config.json", false},
		{"main.go", false},
		{"script.py", false},
		{"document.pdf", false},
		{"archive.zip", false},
		{"myhost.somethingverylongtld", false},
		{"a.b.c.d.e.f.com", false},
		{"ab", false},
		{"a.b", false},
		{"host/name", false},
		{"host_name", false},
	}

	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			result := IsValid(tt.target)
			if result != tt.expected {
				t.Errorf("isValidTarget(%q) = %v, expected %v", tt.target, result, tt.expected)
			}
		})
	}
}

func collectWalkHosts(ctx context.Context, include, exclude []string, max int) ([]string, error) {
	hosts := make([]string, 0)
	_, err := WalkHosts(ctx, include, exclude, max, func(host string) error {
		hosts = append(hosts, host)
		return nil
	})
	return hosts, err
}

var enumerateHostsCases = []struct {
	name      string
	include   []string
	exclude   []string
	expected  int
	wanterror bool
}{
	{"full /24", []string{"192.168.1.0/24"}, []string{}, 256, false},
	{"exclude single host", []string{"192.168.1.0/24"}, []string{"192.168.1.30/32"}, 255, false},
	{"exclude /30 block", []string{"192.168.1.0/24"}, []string{"192.168.1.30/30"}, 252, false},
	{"invalid prefix length", []string{"192.168.1.0/33"}, []string{}, 0, true},
	{"single address", []string{"192.168.1.1"}, []string{}, 1, false},
}

func TestEnumerateHosts(t *testing.T) {
	for _, tt := range enumerateHostsCases {
		t.Run(tt.name, func(t *testing.T) {
			hosts, err := collectWalkHosts(context.Background(), tt.include, tt.exclude, DefaultMaxEnumeratedHosts)
			if tt.wanterror {
				if err == nil {
					t.Fatalf("include=%v exclude=%v: expected error, got none", tt.include, tt.exclude)
				}
				return
			}
			if err != nil {
				t.Fatalf("include=%v exclude=%v: unexpected error: %v", tt.include, tt.exclude, err)
			}
			if len(hosts) != tt.expected {
				t.Errorf("include=%v exclude=%v: got %d hosts, want %d", tt.include, tt.exclude, len(hosts), tt.expected)
			}
		})
	}
}

var patternTestCases = []struct {
	pattern  string
	expected []string
	wanterr  bool
}{
	{
		"ns[1-3].example.com",
		[]string{"ns1.example.com", "ns2.example.com", "ns3.example.com"},
		false,
	},
	{
		"ns[01-44].example.com",
		func() []string {
			var result []string
			for i := 1; i <= 44; i++ {
				result = append(result, "ns"+padZero(i, 2)+".example.com")
			}
			return result
		}(),
		false,
	},
	{
		"server[5-7].dc[1-2].example.com",
		[]string{
			"server5.dc1.example.com", "server5.dc2.example.com",
			"server6.dc1.example.com", "server6.dc2.example.com",
			"server7.dc1.example.com", "server7.dc2.example.com",
		},
		false,
	},
	{
		"web[001-003].example.com",
		[]string{"web001.example.com", "web002.example.com", "web003.example.com"},
		false,
	},
	{
		"simple.example.com",
		[]string{"simple.example.com"},
		false,
	},
	{
		"bad[5-3].example.com",
		nil,
		true,
	},
	{
		"10.42.0.[11-14]",
		[]string{"10.42.0.11", "10.42.0.12", "10.42.0.13", "10.42.0.14"},
		false,
	},
	{
		"192.168.1.[10-20]",
		[]string{
			"192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.14",
			"192.168.1.15", "192.168.1.16", "192.168.1.17", "192.168.1.18", "192.168.1.19",
			"192.168.1.20",
		},
		false,
	},
	{
		"10.[1-2].0.[1-2]",
		[]string{
			"10.1.0.1", "10.1.0.2",
			"10.2.0.1", "10.2.0.2",
		},
		false,
	},
	// New IP range syntax without brackets (nmap-style)
	{
		"10.42.0.11-14",
		[]string{"10.42.0.11", "10.42.0.12", "10.42.0.13", "10.42.0.14"},
		false,
	},
	{
		"192.168.1.10-20",
		[]string{
			"192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.14",
			"192.168.1.15", "192.168.1.16", "192.168.1.17", "192.168.1.18", "192.168.1.19",
			"192.168.1.20",
		},
		false,
	},
	{
		"10.0.0.1-5",
		[]string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"},
		false,
	},
	{
		"192.168.1.250-255",
		[]string{"192.168.1.250", "192.168.1.251", "192.168.1.252", "192.168.1.253", "192.168.1.254", "192.168.1.255"},
		false,
	},
	// Invalid IP ranges
	{
		"10.42.0.20-10",
		nil,
		true,
	},
	{
		"10.42.0.1-256",
		nil,
		true,
	},
}

func padZero(num, width int) string {
	var result string
	numStr := ""
	n := num
	if n == 0 {
		numStr = "0"
	} else {
		for n > 0 {
			numStr = string(rune('0'+n%10)) + numStr
			n /= 10
		}
	}

	for len(numStr) < width {
		numStr = "0" + numStr
	}
	result = numStr
	return result
}

func TestExpandHostPattern(t *testing.T) {
	for _, tt := range patternTestCases {
		t.Run(tt.pattern, func(t *testing.T) {
			result, err := collectWalkHosts(context.Background(), []string{tt.pattern}, nil, DefaultMaxEnumeratedHosts)
			if tt.wanterr {
				if err == nil {
					t.Fatalf("ExpandHostPattern(%q): expected error but got none", tt.pattern)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExpandHostPattern(%q): unexpected error: %v", tt.pattern, err)
			}
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ExpandHostPattern(%q)\ngot:  %v\nwant: %v", tt.pattern, result, tt.expected)
			}
		})
	}
}

func TestExpandHostPatterns(t *testing.T) {
	patterns := []string{"ns[1-2].example.com", "web[1-2].example.com"}
	expected := []string{
		"ns1.example.com", "ns2.example.com",
		"web1.example.com", "web2.example.com",
	}
	result, err := collectWalkHosts(context.Background(), patterns, nil, DefaultMaxEnumeratedHosts)
	if err != nil {
		t.Errorf("ExpandHostPatterns(%v) unexpected error: %v", patterns, err)
	}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("ExpandHostPatterns(%v)\ngot:  %v\nwant: %v", patterns, result, expected)
	}
}

func TestEnumerateHostsRejectsHugeIPv6RangeBeforeMaterializingIt(t *testing.T) {
	hosts, err := collectWalkHosts(context.Background(), []string{"2001:db8::/32"}, nil, 100)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected target-limit error, got %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("materialized %d hosts before rejecting known oversized CIDR", len(hosts))
	}
}

func TestWalkHostsPreflightsCIDRCardinality(t *testing.T) {
	yields := 0
	count, err := WalkHosts(context.Background(), []string{"0.0.0.0/0"}, nil, 32, func(string) error {
		yields++
		return nil
	})
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected target-limit error, got %v", err)
	}
	if count != 0 || yields != 0 {
		t.Fatalf("preflight emitted targets: count=%d yields=%d", count, yields)
	}
}

func TestWalkHostsPreflightsPatternCardinality(t *testing.T) {
	yields := 0
	count, err := WalkHosts(context.Background(), []string{"host[1-999999999].example"}, nil, 32, func(string) error {
		yields++
		return nil
	})
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected target-limit error, got %v", err)
	}
	if count != 0 || yields != 0 {
		t.Fatalf("preflight emitted targets: count=%d yields=%d", count, yields)
	}
}

func TestHostPatternCardinalityMultipliesNestedRanges(t *testing.T) {
	exceeds, err := hostPatternCardinalityExceeds("rack[1-10]-host[01-20]", 199)
	if err != nil {
		t.Fatal(err)
	}
	if !exceeds {
		t.Fatal("200-target nested pattern was not detected above limit 199")
	}
	exceeds, err = hostPatternCardinalityExceeds("rack[1-10]-host[01-20]", 200)
	if err != nil {
		t.Fatal(err)
	}
	if exceeds {
		t.Fatal("200-target nested pattern exceeded exact limit 200")
	}
}

func TestSelectKnownHostsRetainsOnlyDatabaseCandidates(t *testing.T) {
	selected, err := SelectKnownHosts(
		context.Background(),
		[]string{"192.0.2.0/24", "2001:db8::1"},
		[]string{"192.0.2.20"},
		300,
		[]string{"192.0.2.10", "192.0.2.20", "198.51.100.1", "2001:0db8::1"},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"192.0.2.10": true, "2001:db8::1": true}
	if !reflect.DeepEqual(selected, want) {
		t.Fatalf("unexpected known-host intersection: got %v, want %v", selected, want)
	}
}

func TestEnumerateHostsDeduplicatesOverlappingInputs(t *testing.T) {
	hosts, err := collectWalkHosts(context.Background(), []string{
		"192.0.2.0/30",
		"192.0.2.2/31",
		"192.0.2.1",
	}, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("unexpected hosts: got %v, want %v", hosts, want)
	}
}

func TestEnumerateHostsAppliesCIDRAndCanonicalNameExclusions(t *testing.T) {
	hosts, err := collectWalkHosts(context.Background(), []string{
		"192.0.2.0/29",
		"Server.EXAMPLE.com",
		"other.example.com",
	}, []string{"192.0.2.2/31", "server.example.com"}, 20)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"192.0.2.0", "192.0.2.1", "192.0.2.4", "192.0.2.5",
		"192.0.2.6", "192.0.2.7", "other.example.com",
	}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("unexpected hosts: got %v, want %v", hosts, want)
	}
}

func TestWalkHostsHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var hosts []string
	count, err := WalkHosts(ctx, []string{"198.51.100.0/24"}, nil, 256, func(host string) error {
		hosts = append(hosts, host)
		if len(hosts) == 3 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if count != 3 || len(hosts) != 3 {
		t.Fatalf("emitted %d hosts and returned count %d after cancellation", len(hosts), count)
	}
}

func TestWalkHostsRejectsInvalidArguments(t *testing.T) {
	tests := []struct {
		name  string
		ctx   context.Context
		max   int
		yield func(string) error
	}{
		{name: "nil context", max: 1, yield: func(string) error { return nil }},
		{name: "zero limit", ctx: context.Background(), yield: func(string) error { return nil }},
		{name: "nil yield", ctx: context.Background(), max: 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := WalkHosts(test.ctx, []string{"example.com"}, nil, test.max, test.yield); err == nil {
				t.Fatal("WalkHosts accepted invalid arguments")
			}
		})
	}
}

func TestWalkHostsRejectsMalformedHostnames(t *testing.T) {
	for _, hostname := range []string{"host..example", "-host.example", "bad_host.example"} {
		if _, err := WalkHosts(context.Background(), []string{hostname}, nil, 1, func(string) error { return nil }); err == nil {
			t.Fatalf("WalkHosts accepted malformed hostname %q", hostname)
		}
	}
}

func FuzzWalkHostsBounded(f *testing.F) {
	for _, seed := range []string{
		"192.0.2.0/24",
		"2001:db8::/64",
		"server[01-20].example.com",
		"10.0.0.1-20",
		"not a target",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, pattern string) {
		const limit = 32
		count, _ := WalkHosts(context.Background(), []string{pattern}, nil, limit, func(string) error {
			return nil
		})
		if count > limit {
			t.Fatalf("emitted %d targets with limit %d", count, limit)
		}
	})
}

func TestIsLocalIP(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"IPv4 localhost", "127.0.0.1", true},
		{"IPv4 localhost alt", "127.0.1.1", true},
		{"IPv6 localhost", "::1", true},
		{"IPv6 link-local", "fe80::1", true},
		{"IPv6 link-local 2", "fe90::abcd", true},
		{"IPv6 multicast", "ff00::1", true},
		{"IPv6 multicast 2", "ff02::1", true},
		{"IPv4 zero network", "0.0.0.0", true},
		{"IPv4 link-local", "169.254.1.1", true},
		{"IPv4 multicast", "224.0.0.1", true},
		{"IPv4 broadcast", "255.255.255.255", true},
		{"IPv4 private 10", "10.0.0.1", false},
		{"IPv4 private 192.168", "192.168.1.1", false},
		{"IPv4 private 172.16", "172.16.0.1", false},
		{"IPv4 public", "8.8.8.8", false},
		{"IPv4 public 2", "203.0.113.1", false},
		{"IPv6 public", "2001:db8::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsLocalIP(tt.ip)
			if result != tt.expected {
				t.Errorf("isLocalIP(%s) = %v, expected %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestIsLocalHostname(t *testing.T) {
	tests := []struct {
		name     string
		hostname string
		expected bool
	}{
		{"localhost", "localhost", true},
		{"localhost caps", "LOCALHOST", true},
		{"ip6-localhost", "ip6-localhost", true},
		{"ip6-loopback", "ip6-loopback", true},
		{"ip6-localnet", "ip6-localnet", true},
		{"ip6-mcastprefix", "ip6-mcastprefix", true},
		{"ip6-allnodes", "ip6-allnodes", true},
		{"ip6-allrouters", "ip6-allrouters", true},
		{"broadcasthost", "broadcasthost", true},
		{"web server", "web-server.example.com", false},
		{"db server", "db-primary.internal", false},
		{"api", "api.company.local", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsLocalHostname(tt.hostname)
			if result != tt.expected {
				t.Errorf("isLocalHostname(%s) = %v, expected %v", tt.hostname, result, tt.expected)
			}
		})
	}
}
