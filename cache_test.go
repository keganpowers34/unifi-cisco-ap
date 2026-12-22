package main

import (
	"testing"
)

type countCLI struct {
	fakeCLI
	n int
}

func (c *countCLI) Run(s string) (string, error) { c.n++; return c.fakeCLI.Run(s) }

func TestCacheGivesSameReportWithFewerCommands(t *testing.T) {
	f := &countCLI{fakeCLI: loadCLI(t, "testdata/cli-clients.json")}
	A0, _ := collect(f, "AP0200-5E10-0001")
	full := f.n
	var C cache
	var acc trafficAcc
	A1, _ := collectWith(f, "AP0200-5E10-0001", &C)
	acc.update(A1)
	f.n = 0
	A2, _ := collectWith(f, "AP0200-5E10-0001", &C)
	acc.update(A2) // same client counters again -> no double counting
	if f.n >= full {
		t.Fatalf("cached round ran %d commands, full %d", f.n, full)
	}
	st := goldenState()
	a := norm(buildReport(A0, st, "02:00:5e:10:00:01", "AP0200-5E10-0001", 100))
	b := norm(buildReport(A2, st, "02:00:5e:10:00:01", "AP0200-5E10-0001", 100))
	var d []string
	diff("$", b, a, &d)
	for _, x := range d {
		t.Error(x)
	}
	t.Logf("full round %d commands, cached %d", full, f.n)
}
