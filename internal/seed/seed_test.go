package seed

import (
	"testing"

	"github.com/matglas/gatehouse/internal/core"
)

func TestSeedCreatesDemoRequests(t *testing.T) {
	store, err := core.New(t.TempDir(), "default")
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}

	ids, err := Seed(store)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if len(ids) != 4 {
		t.Fatalf("got %d ids, want 4", len(ids))
	}

	for _, id := range ids {
		if store.Request(id) == nil {
			t.Fatalf("request %s was not written", id)
		}
		if store.Status(id) == nil {
			t.Fatalf("status %s was not written", id)
		}
	}

	if got := store.Request(ids[0]).Trigger.Kind; got != "denial" {
		t.Fatalf("first trigger kind = %q, want denial", got)
	}
	if got := store.Status(ids[1]).State; got != core.StateNeedsYou {
		t.Fatalf("host state = %q, want needs_you", got)
	}
	if got := store.Status(ids[2]).State; got != core.StateNeedsInfo {
		t.Fatalf("needs-info state = %q, want needs_info", got)
	}
	if got := store.Status(ids[3]).State; got != core.StateNeedsYou {
		t.Fatalf("scripted state = %q, want needs_you", got)
	}
}
