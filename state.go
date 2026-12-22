package main

import (
	"encoding/json"
	"os"
)

type State struct {
	Adopted    bool   `json:"adopted"`
	AuthKey    string `json:"authkey"`
	CfgVersion string `json:"cfgversion"`
	InformURL  string `json:"inform_url"`
	AnonID     string `json:"anon_id"`
	Locating   bool   `json:"locating"`
	FwVer      string `json:"fwver,omitempty"`
	WifiSig    string `json:"wifi_sig,omitempty"`
	// Vaps maps "<UniFi wlan id>,<wifi0|wifi1>" to the vap devname UniFi assigned (wireless.N.devname); UniFi matches clients by it
	Vaps map[string]string `json:"vaps,omitempty"`
}

// informURL is where an AP that is not adopted yet reports to (unifiap.json: Inform)
var informURL = "http://192.168.1.1:8080/inform"

func defaultState() *State {
	return &State{AuthKey: defaultKey, CfgVersion: "?", InformURL: informURL}
}

func loadState(path string) *State {
	st := defaultState()
	for _, p := range []string{path, path + ".bak"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var s State
		if json.Unmarshal(b, &s) == nil && s.AuthKey != "" && s.InformURL != "" {
			return &s
		}
	}
	return st
}

func saveState(path string, st *State) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	for _, p := range []string{path, path + ".bak"} {
		if err := os.WriteFile(p+".new", b, 0600); err != nil {
			return err
		}
		if err := os.Rename(p+".new", p); err != nil {
			return err
		}
	}
	return nil
}
