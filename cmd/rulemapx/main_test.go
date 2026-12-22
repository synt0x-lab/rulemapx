package main

import (
	"testing"
	"time"
)

func TestBuildTime(t *testing.T) {
	now := time.Unix(1000, 0)
	for epoch, want := range map[string]int64{"": 1000, "999": 999, "1000": 1000, "1001": -1, "x": -1} {
		t.Setenv("SOURCE_DATE_EPOCH", epoch)
		got, err := buildTime(now)
		if want < 0 {
			if err == nil {
				t.Errorf("%q accepted as %s", epoch, got)
			}
			continue
		}
		if err != nil || got.Unix() != want {
			t.Errorf("%q: got %s, %v", epoch, got, err)
		}
	}
}
