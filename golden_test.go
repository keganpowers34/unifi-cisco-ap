package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
)

type fakeCLI map[string]string

func (f fakeCLI) Run(c string) (string, error) {
	if v, ok := f[c]; ok {
		return v, nil
	}
	return "", nil
}

func loadCLI(t *testing.T, p string) fakeCLI {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func norm(v any) any {
	b, _ := json.Marshal(v)
	var o any
	json.Unmarshal(b, &o)
	return o
}

func diff(path string, a, b any, out *[]string) {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			*out = append(*out, path+": type")
			return
		}
		for k := range av {
			if _, ok := bv[k]; !ok {
				*out = append(*out, path+"."+k+": only in Go")
			}
		}
		for k := range bv {
			if _, ok := av[k]; !ok {
				*out = append(*out, path+"."+k+": only in Tcl")
				continue
			}
			diff(path+"."+k, av[k], bv[k], out)
		}
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			*out = append(*out, fmt.Sprintf("%s: len %d vs %v", path, len(av), b))
			return
		}
		for i := range av {
			diff(fmt.Sprintf("%s[%d]", path, i), av[i], bv[i], out)
		}
	default:
		if !reflect.DeepEqual(a, b) {
			*out = append(*out, fmt.Sprintf("%s: go=%v tcl=%v", path, a, b))
		}
	}
}

// The Tcl adapter never sent these; the Go port adds them so UniFi will provision WPA3/SAE networks.
func addSAECaps(tcl map[string]any) {
	tcl["fw2_caps"], tcl["fw3_caps"] = float64(407437312), float64(206)
	for _, v := range tcl["vap_table"].([]any) { // Go adds the UniFi wlan id (Cisco profile unifi2 -> "2")
		v.(map[string]any)["id"] = "2"
		for _, s := range v.(map[string]any)["sta_table"].([]any) {
			sm := s.(map[string]any)
			sm["vlan_id"] = sm["vlan"]
			if sm["hostname"] == "" {
				delete(sm, "hostname")
			}
		}
	}
	caps := [][2]float64{{16404, 31}, {201474052, 31}}
	for i, r := range tcl["radio_table"].([]any) {
		r.(map[string]any)["radio_caps"], r.(map[string]any)["radio_caps2"] = caps[i][0], caps[i][1]
	}
}

// New in Go (radio stats, network counters, client averages) - covered by radiostats_test.go, not in the Tcl output.
func stripNew(j map[string]any) {
	for _, v := range j["vap_table"].([]any) {
		for _, k := range []string{"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_mcast", "tx_mcast", "rx_bcast", "tx_bcast",
			"tx_retries", "tx_combined_retries", "tx_rts_retries", "wifi_tx_attempts", "wifi_tx_dropped", "tx_success", "tx_total",
			"tx_dropped", "tx_errors", "rx_errors", "rx_crypts", "rx_dropped", "rx_frags", "rx_nwids", "mac_filter_rejections",
			"avg_client_signal", "satisfaction"} {
			delete(v.(map[string]any), k)
		}
	}
	for _, r := range j["radio_table"].([]any) {
		delete(r.(map[string]any), "athstats")
	}
}

func goldenState() *State {
	return &State{Adopted: true, AuthKey: "00112233445566778899aabbccddeeff", CfgVersion: "abc123",
		InformURL: "http://192.168.1.1:8080/inform", AnonID: "test-anon"}
}

func TestReportMatchesTclAdapter(t *testing.T) {
	cli := loadCLI(t, "testdata/cli-live.json")
	A, err := collect(cli, "AP0200-5E10-0001")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile("testdata/tcl-golden.json")
	var tcl map[string]any
	if err := json.Unmarshal(b, &tcl); err != nil {
		t.Fatal(err)
	}
	now := int64(tcl["time"].(float64))
	addSAECaps(tcl)
	goj := norm(buildReport(A, goldenState(), "02:00:5e:10:00:01", "AP0200-5E10-0001", now))
	stripNew(goj.(map[string]any))
	stripNew(tcl)
	var d []string
	diff("$", goj, tcl, &d)
	for _, x := range d {
		t.Error(x)
	}
}

func TestClientsMatchTclAdapter(t *testing.T) {
	cli := loadCLI(t, "testdata/cli-clients.json")
	A, err := collect(cli, "AP0200-5E10-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(A.Clients) != 2 {
		t.Fatalf("clients parsed: %d", len(A.Clients))
	}
	b, _ := os.ReadFile("testdata/tcl-golden-clients.json")
	var tcl map[string]any
	if err := json.Unmarshal(b, &tcl); err != nil {
		t.Fatal(err)
	}
	addSAECaps(tcl)
	now := int64(tcl["time"].(float64))
	addSAECaps(tcl)
	goj := norm(buildReport(A, goldenState(), "02:00:5e:10:00:01", "AP0200-5E10-0001", now))
	stripNew(goj.(map[string]any))
	stripNew(tcl)
	var d []string
	diff("$", goj, tcl, &d)
	for _, x := range d {
		t.Error(x)
	}
}
