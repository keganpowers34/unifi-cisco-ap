package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestWifiAndRadioMatchTcl(t *testing.T) {
	sc, err := os.ReadFile("testdata/system_cfg.txt")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/wifi-tcl.txt")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range wifiPlan(string(sc)) {
		h := "0"
		if e.Hidden {
			h = "1"
		}
		out = append(out, fmt.Sprintf("PLAN|%s|%s|%s|%s|%s|%s|%s|%s", e.ID, e.SSID, strings.Join(e.Bands, ","), h, e.VLAN, strings.Join(e.AKM, ","), e.PMF, e.PSK))
		for _, l := range wifiCfgLines(e) {
			out = append(out, "LINE|"+l)
		}
	}
	r := wantRadio(string(sc))
	out = append(out, fmt.Sprintf("RADIO|%s|%s|%s|%s", r.Ch, r.W, r.PM, r.DBm))
	got := strings.Join(out, "\n")
	w := strings.TrimSpace(string(want))
	// intentional change vs Tcl: the 9800 needs the passphrase before SAE, so set-key now follows "no security wpa akm dot1x"
	var re []string
	var key string
	for _, l := range strings.Split(w, "\n") {
		if strings.HasPrefix(l, "LINE|security wpa psk set-key") {
			key = l
			continue
		}
		re = append(re, l)
	}
	var fixed []string
	for _, l := range re {
		fixed = append(fixed, l)
		if l == "LINE|no security wpa akm dot1x" {
			fixed = append(fixed, key)
		}
	}
	w = strings.Join(fixed, "\n")
	if got != w {
		gl, wl := strings.Split(got, "\n"), strings.Split(w, "\n")
		for i := 0; i < len(gl) || i < len(wl); i++ {
			var a, b string
			if i < len(gl) {
				a = gl[i]
			}
			if i < len(wl) {
				b = wl[i]
			}
			if a != b {
				t.Errorf("line %d: go=%q tcl=%q", i, a, b)
			}
		}
	}
}

func TestWifiApplyKeepsOnlyUnifiWLANs(t *testing.T) {
	sc, _ := os.ReadFile("testdata/system_cfg.txt")
	plan := wifiPlan(string(sc))
	cisco := [][2]string{{"1", "old"}, {"18", "unifi2"}}
	lines, keep, others := wifiApplyLines(plan, cisco, func(string, ...any) {})
	if strings.Join(keep, ",") != "unifi2" || strings.Join(others, ",") != "old" {
		t.Fatal(keep, others)
	}
	tail := strings.Join(lines[len(lines)-7:], "|")
	if tail != "wireless tag policy default-policy-tag|wlan unifi2 policy default-policy-profile|no wlan old policy default-policy-profile|exit|wlan old|shutdown|exit" {
		t.Fatal(tail)
	}
	if planSig(plan) == planSig(wifiPlan(strings.Replace(string(sc), "FakePass-1!x", "Other", 1))) {
		t.Fatal("passphrase change not detected")
	}
}
