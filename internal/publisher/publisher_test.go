// SPDX-License-Identifier: AGPL-3.0-only

package publisher

import (
	"context"
	"testing"
	"time"
)

func TestMemoryStoreListFiltersAndPagination(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	base := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	mk := func(name, username, email, website, status string, at time.Time) {
		t.Helper()
		app := Application{
			Tenant: "playos", KeycloakSub: "sub-" + username, Username: username, Email: email,
			PublisherName: name, Website: website, Reason: "reason text long enough", Status: status,
		}
		if _, err := store.Create(ctx, app, username, at); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}
	mk("Alpha Studio", "alice", "alice@example.test", "https://alpha.example", StatusPending, base)
	mk("Beta Workshop", "bob", "bob@example.test", "https://beta.example", StatusPending, base.Add(time.Minute))
	mk("Gamma Games", "carol", "carol@example.test", "https://gamma.example", StatusPending, base.Add(2*time.Minute))
	if _, err := store.Approve(ctx, "playos", 3, "admin-1", "admin", base.Add(3*time.Minute), func(context.Context, string) error { return nil }); err != nil {
		t.Fatalf("approve gamma: %v", err)
	}

	all, err := store.List(ctx, ListFilter{Tenant: "playos"})
	if err != nil || len(all) != 3 {
		t.Fatalf("list all: %+v err=%v", all, err)
	}
	if all[0].PublisherName != "Gamma Games" || all[2].PublisherName != "Alpha Studio" {
		t.Fatalf("order newest-first: %+v", all)
	}
	pending, err := store.List(ctx, ListFilter{Tenant: "playos", Status: StatusPending})
	if err != nil || len(pending) != 2 {
		t.Fatalf("status filter pending: %+v err=%v", pending, err)
	}
	approved, err := store.List(ctx, ListFilter{Tenant: "playos", Status: StatusApproved})
	if err != nil || len(approved) != 1 || approved[0].PublisherName != "Gamma Games" {
		t.Fatalf("status filter approved: %+v err=%v", approved, err)
	}
	byName, err := store.List(ctx, ListFilter{Tenant: "playos", Query: "WORKSHOP"})
	if err != nil || len(byName) != 1 || byName[0].PublisherName != "Beta Workshop" {
		t.Fatalf("query name filter: %+v err=%v", byName, err)
	}
	bySite, err := store.List(ctx, ListFilter{Tenant: "playos", Query: "gamma.example"})
	if err != nil || len(bySite) != 1 || bySite[0].PublisherName != "Gamma Games" {
		t.Fatalf("query website filter: %+v err=%v", bySite, err)
	}
	page, err := store.List(ctx, ListFilter{Tenant: "playos", Limit: 1, Offset: 1})
	if err != nil || len(page) != 1 || page[0].PublisherName != "Beta Workshop" {
		t.Fatalf("limit/offset page: %+v err=%v", page, err)
	}
	past, err := store.List(ctx, ListFilter{Tenant: "playos", Limit: 10, Offset: 10})
	if err != nil || len(past) != 0 {
		t.Fatalf("offset past end: %+v err=%v", past, err)
	}
	otherTenant, err := store.List(ctx, ListFilter{Tenant: "other"})
	if err != nil || len(otherTenant) != 0 {
		t.Fatalf("tenant isolation: %+v err=%v", otherTenant, err)
	}
}
