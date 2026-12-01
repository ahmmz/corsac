package collection

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/store/storetest"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/workspace"
)

func TestTargetsPreservesEligibilityScopesAndFilters(t *testing.T) {
	db := storetest.OpenDB(t)
	for _, row := range []struct{ address, scope, status string }{
		{"192.0.2.1:22", "local", ""},
		{"192.0.2.2:22", "local", "partial"},
		{"192.0.2.3:22", "local", "completed"},
		{"192.0.2.1:22", "jump", ""},
	} {
		if err := db.AddOrUpdateHost(host.Scan{Address: row.address, ProxyScope: row.scope}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,result,last_tested) VALUES (?,?,'operator','test','password','exec',datetime('now'))`, row.address, row.scope); err != nil {
			t.Fatal(err)
		}
		if row.status != "" {
			id, err := db.CreateCollectionSession(row.address, row.scope, "operator", "default")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE collection_sessions SET status=? WHERE id=?", row.status, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	service := New(&workspace.Store{DB: db}, nil)
	for _, test := range []struct {
		name      string
		selection Selection
		scope     string
		want      []string
	}{
		{"new only", Selection{}, "local", []string{"192.0.2.1:22|local"}},
		{"all", Selection{All: true}, "local", []string{"192.0.2.1:22|local", "192.0.2.2:22|local", "192.0.2.3:22|local"}},
		{"failed takes precedence", Selection{All: true, Failed: true}, "local", []string{"192.0.2.2:22|local"}},
		{"all with address filters", Selection{All: true, Include: []string{"192.0.2.0/24"}, Exclude: []string{"192.0.2.2"}}, "local", []string{"192.0.2.1:22|local", "192.0.2.3:22|local"}},
		{"scope", Selection{}, "jump", []string{"192.0.2.1:22|jump"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := service.Targets(context.Background(), test.scope, test.selection)
			if err != nil {
				t.Fatal(err)
			}
			var identities []string
			for _, access := range got {
				identities = append(identities, access.Address+"|"+access.ProxyScope)
			}
			if !reflect.DeepEqual(identities, test.want) {
				t.Fatalf("targets=%v want=%v", identities, test.want)
			}
		})
	}
}

func TestFilterTargetsPreservesAccountsPortsScopesAndOrder(t *testing.T) {
	targets := []credential.Access{
		{Address: "192.0.2.1:2222", ProxyScope: "jump:22", User: "admin"},
		{Address: "192.0.2.2:22", ProxyScope: "local", User: "root"},
		{Address: "192.0.2.1:22", ProxyScope: "local", User: "other"},
		{Address: "[2001:db8::1]:22", ProxyScope: "local", User: "ipv6"},
	}
	for _, test := range []struct {
		name             string
		include, exclude []string
		want             []credential.Access
	}{
		{"same address across scopes and ports", []string{"192.0.2.1"}, nil, []credential.Access{targets[0], targets[2]}},
		{"exclude only retains existing empty-include behavior", nil, []string{"192.0.2.2", "2001:db8::1"}, []credential.Access{}},
		{"IPv6", []string{"2001:db8::/126"}, nil, []credential.Access{targets[3]}},
		{"include cannot add hosts", []string{"198.51.100.1"}, nil, []credential.Access{}},
		{"no filters", nil, nil, targets},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := FilterTargets(context.Background(), targets, test.include, test.exclude)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("filtered candidates=%+v, want %+v; error=%v", got, test.want, err)
			}
		})
	}
}

func TestFilterTargetsRejectsMalformedAndUnboundedInputs(t *testing.T) {
	if _, err := FilterTargets(context.Background(), []credential.Access{{Address: "invalid"}}, []string{"192.0.2.1"}, nil); err == nil {
		t.Fatal("malformed stored endpoint accepted")
	}
	targets := []credential.Access{{Address: "192.0.2.1:22", ProxyScope: "local"}}
	if _, err := FilterTargets(context.Background(), targets, []string{"0.0.0.0/0"}, nil); !errors.Is(err, target.ErrLimitExceeded) {
		t.Fatalf("unbounded include error=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := FilterTargets(ctx, targets, []string{"192.0.2.1"}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled filter error=%v", err)
	}
}
