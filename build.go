package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type obj = map[string]any

var reVer = regexp.MustCompile(`^[0-9][0-9.]+$`)

const (
	model        = "UAP6MP"
	modelDisplay = "U6-Pro"
	baseVersion  = "8.8.16.20189"
	defaultKey   = "ba86f2bbe107c7c57eb5f2690775c712"
)

func fwver(st *State) string {
	if reVer.MatchString(st.FwVer) {
		return st.FwVer
	}
	return baseVersion
}

func staJSON(c client, now int64, width int) obj {
	if c.HasMCS {
		c.Rate = phyRate(c.Proto, c.MCS, c.SS, width)
	}
	noise := c.RSSI - c.SNR
	radio := "na"
	if c.Slot == 0 {
		radio = "ng"
	}
	isAX := strings.Contains(c.Proto, "ax")
	isAC := strings.Contains(c.Proto, "ac") || isAX
	sat := 50
	if c.SNR >= 25 {
		sat = 98
	} else if c.SNR >= 15 {
		sat = 80
	}
	o := obj{"mac": c.MAC, "ip": c.IP,
		"authorized": c.State == "Run", "state": 15, "state_ht": true, "state_pwrmgt": false,
		"rssi": c.SNR, "signal": c.RSSI, "noise": noise, "channel": c.Ch, "radio": radio,
		"tx_rate": int(c.Rate * 1000), "rx_rate": int(c.Rate * 1000), "tx_bytes": c.TxB, "rx_bytes": c.RxB,
		"tx_packets": c.TxP, "rx_packets": c.RxP, "uptime": c.Dur, "idletime": 0,
		"assoc_time": now - int64(c.Dur), "latest_assoc_time": now - int64(c.Dur),
		"is_11ax": isAX, "is_11ac": isAC, "is_11n": true, "is_11b": false,
		"vlan": c.VLAN, "vlan_id": c.VLAN, "nss": c.SS, "ccq": 1000, "satisfaction": sat,
		"tx_retries": 0, "tx_power": 0, "anomalies": 0, "qos_policy_applied": true}
	if c.Host != "" {
		o["hostname"] = c.Host
	}
	return o
}

type radioDef struct {
	slot            int
	name, radio     string
	minp, maxp, nss int
	caps, caps2     int64 // per-radio capability bits; UniFi uses these to decide WPA3/SAE support
}

// caps values are the ones a real UniFi 6 AP (U6-Enterprise, firmware 8.8.16) reports
var radioDefs = []radioDef{{0, "wifi0", "ng", 6, 23, 4, 16404, 31}, {1, "wifi1", "na", 6, 26, 4, 201474052, 31}}

func buildReport(A *apData, st *State, mac, apName string, now int64) obj {
	radios := []any{}
	vaps := []any{}
	for _, d := range radioDefs {
		rn := radioNow{Adm: "Disabled", Oper: "Down", Width: 20}
		if r, ok := A.Radio[d.slot]; ok {
			rn = r
		}
		cu := A.CU[d.slot]
		radio := obj{"name": d.name, "radio": d.radio, "builtin_antenna": true,
			"builtin_ant_gain": map[bool]int{true: 5, false: 3}[d.slot == 1],
			"has_dfs":          d.slot == 1, "has_fccdfs": d.slot == 1, "is_11ac": d.slot == 1, "is_11ax": true,
			"max_txpower": d.maxp, "min_txpower": d.minp, "nss": d.nss, "channel": rn.Channel, "ht": strconv.Itoa(rn.Width),
			"radio_caps": d.caps, "radio_caps2": d.caps2}
		if a, ok := A.Ath[d.slot]; ok && rn.Oper == "Up" {
			radio["athstats"] = athJSON(d.name, a)
		}
		radios = append(radios, radio)
		if rn.Oper != "Up" {
			continue
		}
		first := true
		k := 0
		for _, w := range A.WLANs {
			wid, ssid, wst := w[0], w[1], w[2]
			bssid, ok := A.BSSID[fmt.Sprintf("%d,%s", d.slot, wid)]
			if wst != "UP" || !ok {
				continue
			}
			stas := []any{}
			sig, sat := 0, 0
			for _, c := range A.Clients {
				if c.WID != wid || c.Slot != d.slot {
					continue
				}
				s := staJSON(c, now, rn.Width)
				sig += c.RSSI
				sat += s["satisfaction"].(int)
				stas = append(stas, s)
			}
			vap := obj{"name": fmt.Sprintf("%sap%d", d.name, k), "radio_name": d.name, "radio": d.radio,
				"essid": ssid, "bssid": bssid, "channel": rn.Channel, "bw": rn.Width, "tx_power": rn.Power,
				"num_sta": len(stas), "up": true, "state": "RUN", "usage": "user", "cu_total": cu, "ccq": 0,
				"avg_client_signal": 0, "satisfaction": -1, "sta_table": stas}
			if len(stas) > 0 {
				vap["avg_client_signal"], vap["satisfaction"] = sig/len(stas), sat/len(stas)
			}
			addVapCounters(vap, A, d.slot, wid, first)
			first = false
			// UniFi ties a vap (and its clients) to a Wi-Fi network by the id/devname it sent in system_cfg
			if p := A.WLANProf[wid]; strings.HasPrefix(p, "unifi") {
				uid := strings.TrimPrefix(p, "unifi")
				vap["id"] = uid
				if dn, ok := st.Vaps[uid+","+d.name]; ok {
					vap["name"] = dn
				}
			}
			vaps = append(vaps, vap)
			k++
		}
	}
	u := strings.TrimPrefix(st.InformURL, "http://")
	iip := strings.Split(strings.Split(u, "/")[0], ":")[0]
	j := obj{"mac": mac, "serial": strings.ToUpper(strings.ReplaceAll(mac, ":", "")), "model": model, "model_display": modelDisplay,
		"version": fwver(st), "required_version": "6.2.49", "board_rev": 31, "manufacturer_id": 4,
		"hostname": apName, "ip": A.IP, "netmask": A.Netmask, "gateway_ip": A.GW,
		"inform_url": st.InformURL, "inform_ip": iip, "time": now, "uptime": A.Uptime,
		"cfgversion": st.CfgVersion, "default": !st.Adopted, "state": map[bool]int{true: 2, false: 0}[st.Adopted],
		"locating": st.Locating, "isolated": false, "selfrun_beacon": true, "discovery_response": false,
		"country_code": 840, "fw_caps": int64(3892117055), "fw2_caps": 407437312, "fw3_caps": 206, "hw_caps": 4096, "wifi_caps": int64(3984506589), "wifi_caps2": 4206576,
		"sys_error_caps": 0, "has_eth1": false, "has_speaker": false, "ever_crash": false, "uplink": "eth0",
		"system-stats": obj{"cpu": fmt.Sprintf("%d.0", A.CPU), "mem": "30.0", "uptime": strconv.Itoa(A.Uptime)},
		"sys_stats": obj{"loadavg_1": fmt.Sprintf("%.2f", float64(A.CPU)/100), "loadavg_5": "0", "loadavg_15": "0",
			"mem_total": 1073741824, "mem_used": 322122547},
		"if_table": []any{obj{"name": "eth0", "mac": mac, "up": A.EthSpeed > 0, "speed": A.EthSpeed, "full_duplex": true,
			"num_port": 1, "rx_packets": A.EthRx, "tx_packets": A.EthTx}},
		"radio_table": radios, "vap_table": vaps}
	if st.AnonID != "" {
		j["anon_id"] = st.AnonID
	}
	return j
}

var athZero = []string{"ast_ath_reset", "ast_be_xmit", "ast_cst", "ast_deadqueue_reset", "ast_fullqueue_stop", "ast_txto", "ce_send_fail_cnt",
	"invalid_mac_addr_cnt", "n_rx_aggr", "n_rx_pkts", "n_tx_bawadv", "n_tx_bawretries", "n_tx_pkts", "n_tx_queue", "n_tx_retries",
	"n_tx_xretries", "n_txaggr_compgood", "n_txaggr_compretries", "n_txaggr_compxretry", "n_txaggr_prepends", "timeout_waiting_for_vap_cnt"}

// athJSON is the per-radio utilization block UniFi graphs (percent; total = self rx + self tx + interference).
func athJSON(name string, a athStats) obj {
	o := obj{"name": name, "cu_total": a.Total, "cu_self_rx": a.RX, "cu_self_tx": a.TX, "cu_interf": max(0, a.Total-a.RX-a.TX), "noise_floor": a.Noise}
	for _, k := range athZero {
		o[k] = 0
	}
	return o
}

// addVapCounters sets the traffic counters of a vap: bytes/packets per network from client deltas; the radio-wide
// frame counters (multicast, retries, drops, errors) go on the radio's first vap so device totals stay right.
func addVapCounters(v obj, A *apData, slot int, wid string, first bool) {
	c := A.VapCtr[fmt.Sprintf("%d,%s", slot, wid)]
	v["rx_bytes"], v["tx_bytes"], v["rx_packets"], v["tx_packets"] = c[0], c[1], c[2], c[3]
	r := radioCtr{}
	if first {
		r = A.Ctr[slot]
	}
	v["rx_mcast"], v["tx_mcast"], v["rx_bcast"], v["tx_bcast"] = r.McastRx, r.McastTx, 0, 0
	v["tx_retries"], v["tx_combined_retries"], v["tx_rts_retries"] = r.Retry, r.Retry, 0
	v["wifi_tx_attempts"], v["wifi_tx_dropped"] = r.TxData+r.Retry, r.Failed+r.TxDropped
	v["tx_success"], v["tx_total"], v["tx_dropped"], v["tx_errors"] = r.TxData, r.TxData, r.TxDropped, r.Failed
	v["rx_errors"], v["rx_crypts"], v["rx_dropped"], v["rx_frags"], v["rx_nwids"] = r.RxErr+r.Fcs, r.Decrypt, 0, 0, 0
	v["mac_filter_rejections"] = 0
}
