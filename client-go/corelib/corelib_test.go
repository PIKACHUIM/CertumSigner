package corelib

import "testing"

func TestLoadAndSnapshot(t *testing.T) {
	if v := Version(); v == "" {
		t.Fatal("version empty")
	} else {
		t.Logf("version=%s", v)
	}
	st, events, err := Poll()
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	t.Logf("page=%q events=%d files=%d", st.Page, len(events), len(st.Files))
}
