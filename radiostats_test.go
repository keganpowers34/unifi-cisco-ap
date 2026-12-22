package main

import (
	"regexp"
	"testing"
)

func want(t *testing.T, s, re string) int {
	m := regexp.MustCompile(re).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("capture lacks %s", re)
	}
	return atoi(m[1])
}

func TestRadioStatsFromRealCapture(t *testing.T) {
	cli := loadCLI(t, "testdata/cli-phone.json")
	ar := cli["show ap name AP0200-5E10-0001 auto-rf dot11 5ghz"]
	a := parseAutoRF(ar, map[int]int{1: 100})[1]
	if a.Total != want(t, ar, `(?m)Channel Utilization\s*:\s*([0-9]+)%`) || a.TX != want(t, ar, `(?m)Transmit Utilization\s*:\s*([0-9]+)%`) ||
		a.RX != want(t, ar, `(?m)Receive Utilization\s*:\s*([0-9]+)%`) || a.Noise != want(t, ar, `(?m)Channel 100\s*:\s*(-?[0-9]+) dBm\s*$`) {
		t.Fatalf("%+v", a)
	}
	rs := cli["show wireless stats ap name AP0200-5E10-0001 dot11 5ghz"]
	c := parseRadioStats(rs)[1]
	if c.TxData != int64(want(t, rs, `TxDataFrameCount\s*:\s*([0-9]+)`)) || c.Retry != int64(want(t, rs, `RetryCount\s*:\s*([0-9]+)`)) || c.TxData == 0 {
		t.Fatalf("%+v", c)
	}
	A, err := collect(cli, "AP0200-5E10-0001")
	if err != nil {
		t.Fatal(err)
	}
	j := buildReport(A, goldenState(), "02:00:5e:10:00:01", "AP", 1)
	var w1 obj
	for _, r := range j["radio_table"].([]any) {
		if r.(obj)["name"] == "wifi1" {
			w1 = r.(obj)
		}
	}
	ath, ok := w1["athstats"].(obj)
	if !ok || ath["cu_total"] != a.Total || ath["cu_interf"] != max(0, a.Total-a.RX-a.TX) {
		t.Fatalf("%v", w1["athstats"])
	}
	var tx, mc int64
	for _, v := range j["vap_table"].([]any) {
		tx += v.(obj)["tx_bytes"].(int64)
		mc += v.(obj)["tx_mcast"].(int64)
	}
	if tx != A.Clients[0].TxB || mc != c.McastTx {
		t.Fatalf("vap totals tx %d (client %d) mcast %d (radio %d)", tx, A.Clients[0].TxB, mc, c.McastTx)
	}
}

func TestTrafficAccMonotonic(t *testing.T) {
	var acc trafficAcc
	A := &apData{Clients: []client{{MAC: "a", WID: "20", Slot: 1, TxB: 100}, {MAC: "b", WID: "20", Slot: 1, TxB: 50}}}
	acc.update(A)
	A = &apData{Clients: []client{{MAC: "a", WID: "20", Slot: 1, TxB: 130}}} // b left
	acc.update(A)
	if A.VapCtr["1,20"][1] != 180 {
		t.Fatal(A.VapCtr)
	}
	A = &apData{Clients: []client{{MAC: "a", WID: "20", Slot: 1, TxB: 10}, {MAC: "b", WID: "20", Slot: 1, TxB: 5}}} // a reset, b back
	acc.update(A)
	if A.VapCtr["1,20"][1] != 195 {
		t.Fatal(A.VapCtr)
	}
}
