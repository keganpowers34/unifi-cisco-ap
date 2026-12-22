package main

import (
	"math"
	"os"
	"testing"
)

func TestPhyRate(t *testing.T) {
	for _, c := range []struct {
		p       string
		m, n, w int
		want    float64
	}{{"11ax(5)", 11, 2, 80, 1201}, {"11ax(5)", 11, 2, 160, 2402}, {"11ax(5)", 7, 1, 20, 86}, {"11ac", 9, 2, 80, 866.7}, {"11n(5)", 15, 0, 40, 300}} {
		if g := phyRate(c.p, c.m, c.n, c.w); math.Abs(g-c.want) > 1 {
			t.Errorf("%+v got %.1f", c, g)
		}
	}
}

func TestVapsCarryUniFiNamesAndRealClientRate(t *testing.T) {
	cli := loadCLI(t, "testdata/cli-phone.json")
	A, err := collect(cli, "AP0200-5E10-0001")
	if err != nil || len(A.Clients) != 1 {
		t.Fatal(err, len(A.Clients))
	}
	sc, _ := os.ReadFile("testdata/system_cfg_two_networks.txt")
	st := goldenState()
	st.Vaps = vapNames(string(sc))
	j := buildReport(A, st, "02:00:5e:10:00:01", "AP0200-5E10-0001", 100)
	found := false
	for _, v := range j["vap_table"].([]any) {
		v := v.(obj)
		if v["essid"] == "guest wifi" {
			if v["id"] != "4" || v["name"] != "wifi1ap5" {
				t.Fatalf("vap %v %v", v["id"], v["name"])
			}
			s := v["sta_table"].([]any)[0].(obj)
			want := atoi(m1(cdRSSI, cli["show wireless client mac-address 0200.5e10.000a detail"]))
			if s["mac"] != "02:00:5e:10:00:0a" || s["tx_rate"] != 1200980 || s["signal"] != want || want == 0 {
				t.Fatalf("%v %v %v", s["mac"], s["tx_rate"], s["signal"])
			}
			if _, ok := s["hostname"]; ok {
				t.Fatal("hostname must be omitted when unknown")
			}
			found = true
		}
		if v["essid"] == "HouseWiFi" && (v["id"] != "2" || v["name"] != "wifi1ap2") {
			t.Fatalf("HouseWiFi vap %v %v", v["id"], v["name"])
		}
	}
	if !found {
		t.Fatal("guest wifi vap missing")
	}
}
