package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

type reply struct {
	Type      string          `json:"_type"`
	Interval  json.Number     `json:"interval"`
	MgmtCfg   string          `json:"mgmt_cfg"`
	SystemCfg string          `json:"system_cfg"`
	Cmd       string          `json:"cmd"`
	Version   string          `json:"version"`
	Raw       json.RawMessage `json:"-"`
}

var reAuthKey = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// Actions the adapter performs on the controller for a reply.
type actions interface {
	applyWifi(sc string)
	applyRadio(sc string)
	saveLastCfg(sc string)
	restartAP()
	locate(on bool)
	logf(f string, a ...any)
}

// handleReply updates st and runs side effects; returns true when the controller expects an immediate new inform.
func handleReply(body []byte, st *State, act actions) (string, bool) {
	var r reply
	if err := json.Unmarshal(body, &r); err != nil {
		act.logf("reply not JSON: %v", err)
		return "", false
	}
	switch r.Type {
	case "", "noop":
		return r.Type, false
	case "setparam":
		mg := map[string]string{}
		for _, e := range kvLines(r.MgmtCfg) {
			mg[e.k] = e.v
		}
		if k, ok := mg["authkey"]; ok && reAuthKey.MatchString(k) {
			st.AuthKey = strings.ToLower(k)
			st.Adopted = true
		}
		if v, ok := mg["cfgversion"]; ok {
			st.CfgVersion = v
		}
		if v, ok := mg["inform_url"]; ok && strings.HasPrefix(v, "http://") {
			st.InformURL = v
		}
		if r.SystemCfg != "" {
			if v := vapNames(r.SystemCfg); len(v) > 0 {
				st.Vaps = v
			}
			act.saveLastCfg(r.SystemCfg)
			act.applyWifi(r.SystemCfg)
			act.applyRadio(r.SystemCfg)
		}
		act.logf("setparam applied (cfgversion %s)", st.CfgVersion)
		return r.Type, true
	case "cmd":
		switch r.Cmd {
		case "set-locate":
			st.Locating = true
			act.locate(true)
		case "unset-locate":
			st.Locating = false
			act.locate(false)
		case "reboot", "restart":
			act.restartAP()
		}
		act.logf("cmd %s", r.Cmd)
		return r.Type, true
	case "reboot":
		act.restartAP()
		return r.Type, true
	case "upgrade":
		if reVer.MatchString(r.Version) {
			st.FwVer = r.Version
		}
		act.logf("firmware update to %s requested - the Cisco AP keeps its software, now reporting %s", r.Version, r.Version)
		return r.Type, true
	case "setdefault":
		anon := st.AnonID
		*st = *defaultState()
		st.AnonID = anon
		act.logf("setdefault: back to unadopted")
		return r.Type, true
	}
	act.logf("unhandled reply type %s", r.Type)
	return r.Type, false
}

var reWDev = regexp.MustCompile(`^wireless\.([0-9]+)\.(id|parent|devname)$`)

func vapNames(sc string) map[string]string {
	W := map[string]map[string]string{}
	for _, e := range kvLines(sc) {
		if m := reWDev.FindStringSubmatch(e.k); m != nil {
			if W[m[1]] == nil {
				W[m[1]] = map[string]string{}
			}
			W[m[1]][m[2]] = e.v
		}
	}
	out := map[string]string{}
	for _, w := range W {
		if w["id"] != "" && w["parent"] != "" && w["devname"] != "" {
			out[w["id"]+","+w["parent"]] = w["devname"]
		}
	}
	return out
}

var reSecretLine = regexp.MustCompile(`(?i)key|pass|secret|psk|token|x_`)

func stripSecrets(sc string) string {
	var b strings.Builder
	for _, l := range strings.Split(sc, "\n") {
		if !reSecretLine.MatchString(l) {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
