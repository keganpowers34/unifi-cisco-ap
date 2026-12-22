package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type radioNow struct {
	Adm, Oper string
	Width     int
	Power     int
	Channel   int
}

type client struct {
	MAC, WID, State, Proto string
	IP, Host               string
	RSSI, SNR, Ch          int
	RxB, TxB, RxP, TxP     int64
	Rate                   float64
	VLAN, Dur, Slot, SS    int
	MCS                    int
	HasMCS                 bool
}

type apData struct {
	IP, State, Serial, CiscoVer, Netmask, GW string
	Uptime                                   int
	Radio                                    map[int]radioNow
	CU                                       map[int]int
	WLANs                                    [][3]string       // id, ssid, status
	WLANProf                                 map[string]string // Cisco WLAN id -> profile name (unifi<N>)
	Ath                                      map[int]athStats
	Ctr                                      map[int]radioCtr
	VapCtr                                   map[string][4]int64 // "slot,wid" -> rx bytes, tx bytes, rx pkts, tx pkts
	BSSID                                    map[string]string   // "slot,wid" -> mac
	EthSpeed                                 int
	EthRx, EthTx                             int64
	Clients                                  []client
	CPU                                      int
}

// Runner executes one exec-mode CLI command on the controller.
type Runner interface {
	Run(cmd string) (string, error)
}

func m1(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

var (
	reSerial = regexp.MustCompile(`(?m)AP Serial Number\s+:\s*(\S+)`)
	reSwVer  = regexp.MustCompile(`(?m)^Software Version\s+:\s*(\S+)`)
	reMask   = regexp.MustCompile(`(?m)IP Netmask\s+:\s*(\S+)`)
	reGW     = regexp.MustCompile(`(?m)Gateway IP Address\s+:\s*(\S+)`)
	reUp     = regexp.MustCompile(`(?m)^AP Up Time\s+:\s*(.*)$`)
	reWlan   = regexp.MustCompile(`(?m)^([0-9]+) +(\S+) +(.+?) +(UP|DOWN) `)
	reSlotID = regexp.MustCompile(`Slot id\s*:\s*([0-9]+)`)
	reBSSID  = regexp.MustCompile(`^\s+([0-9]+)\s+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})`)
	reEth    = regexp.MustCompile(`(?m)^GigabitEthernet0 +(\S+) +([0-9]+) Mbps +\S+ +([0-9]+) +([0-9]+)`)
	reCPU    = regexp.MustCompile(`five seconds: ([0-9]+)%`)
	reSecs   = []*regexp.Regexp{regexp.MustCompile(`([0-9]+) day`), regexp.MustCompile(`([0-9]+) hour`), regexp.MustCompile(`([0-9]+) minute`), regexp.MustCompile(`([0-9]+) second`)}
	// client detail
	cdIP   = regexp.MustCompile(`(?m)Client IPv4 Address\s*:\s*([0-9.]+)`)
	cdRSSI = regexp.MustCompile(`(?m)Radio Signal Strength Indicator\s*:\s*(-?[0-9]+)`)
	cdSNR  = regexp.MustCompile(`(?m)Signal to Noise Ratio\s*:\s*([0-9]+)`)
	cdCh   = regexp.MustCompile(`(?m)^\s*Channel\s*:\s*([0-9]+)`)
	cdRxB  = regexp.MustCompile(`(?m)Number of Bytes Received(?: from Client)?\s*:\s*([0-9]+)`)
	cdTxB  = regexp.MustCompile(`(?m)Number of Bytes Sent(?: to Client)?\s*:\s*([0-9]+)`)
	cdRxP  = regexp.MustCompile(`(?m)Number of Packets Received(?: from Client)?\s*:\s*([0-9]+)`)
	cdTxP  = regexp.MustCompile(`(?m)Number of Packets Sent(?: to Client)?\s*:\s*([0-9]+)`)
	cdRate = regexp.MustCompile(`(?m)Current Rate\s*:\s*(?:m[0-9]+ ss[0-9]+\s*)?([0-9.]+)`)
	cdSS   = regexp.MustCompile(`(?m)Current Rate\s*:\s*\S* ?ss([0-9]+)`)
	cdMCS  = regexp.MustCompile(`(?m)Current Rate\s*:\s*m([0-9]+)`)
	cdVLAN = regexp.MustCompile(`(?m)^\s*VLAN\s*:\s*([0-9]+)`)
	cdDur  = regexp.MustCompile(`(?m)(?:Session Duration|Connected For)\s*:\s*(.*)$`)
	cdHost = regexp.MustCompile(`(?m)(?:Device Name|Hostname)\s*:\s*(\S.*?)\s*$`)
)

func secsOf(t string) int {
	mul := []int{86400, 3600, 60, 1}
	s := 0
	for i, re := range reSecs {
		if v := m1(re, t); v != "" {
			n, _ := strconv.Atoi(v)
			s += n * mul[i]
		}
	}
	return s
}

func dotmac(m string) string {
	h := strings.ToLower(strings.NewReplacer(".", "", ":", "", "-", "").Replace(m))
	if len(h) != 12 {
		return ""
	}
	return h[0:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:12]
}

func atoi(s string) int     { n, _ := strconv.Atoi(s); return n }
func atoi64(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

// cache keeps slow-changing controller data between rounds (nil = fetch everything, as the Tcl adapter did).
type cache struct {
	at                    time.Time // when config general was read
	serial, ver, mask, gw string
	uptime                int
	ip                    string
	r24                   map[int]radioNow
	cu24                  map[int]int
	r24at                 time.Time
	wlanSig               string
	bssid                 map[string]string
	bssidAt               time.Time
	statsAt               time.Time
	ath                   map[int]athStats
	ctr                   map[int]radioCtr
}

func (c *cache) invalidate() {
	if c != nil {
		*c = cache{}
	}
}

func collect(r Runner, ap string) (*apData, error) { return collectWith(r, ap, nil) }

func collectWith(r Runner, ap string, C *cache) (*apData, error) {
	q := regexp.QuoteMeta(ap)
	A := &apData{Netmask: "255.255.255.0", Radio: map[int]radioNow{}, CU: map[int]int{}, BSSID: map[string]string{}, WLANProf: map[string]string{}}
	run := func(c string) (string, error) { return r.Run(c) }
	s, err := run("show ap summary")
	if err != nil {
		return nil, err
	}
	if m := regexp.MustCompile(`(?m)^` + q + ` +\S+ +\S+ +\S+ +\S+ +\S+ +\S+ +(\S+) +(\S+)`).FindStringSubmatch(s); m != nil {
		A.IP, A.State = m[1], m[2]
	}
	if C != nil && (A.State != "Registered" || A.IP != C.ip) {
		C.invalidate() // AP rejoined or moved: re-read everything
	}
	if C != nil && !C.at.IsZero() && time.Since(C.at) < 5*time.Minute {
		A.Serial, A.CiscoVer, A.Netmask, A.GW = C.serial, C.ver, C.mask, C.gw
		A.Uptime = C.uptime + int(time.Since(C.at).Seconds())
	} else {
		if s, err = run("show ap name " + ap + " config general"); err != nil {
			return nil, err
		}
		A.Serial, A.CiscoVer = m1(reSerial, s), m1(reSwVer, s)
		if v := m1(reMask, s); v != "" {
			A.Netmask = v
		}
		A.GW = m1(reGW, s)
		A.Uptime = secsOf(m1(reUp, s))
		if C != nil {
			C.at, C.serial, C.ver, C.mask, C.gw, C.uptime, C.ip = time.Now(), A.Serial, A.CiscoVer, A.Netmask, A.GW, A.Uptime, A.IP
		}
	}
	reR := regexp.MustCompile(`(?m)^` + q + ` +\S+ +([0-9]+) +(\S+) +(\S+) +([0-9]+) +\*?[0-9]+/[0-9]+ \((-?[0-9]+) dBm\) +\(?([0-9]+)`)
	reL := regexp.MustCompile(`(?m)^` + q + ` +\S+ +([0-9]+) +([0-9]+) +([0-9]+) *$`)
	for _, band := range []string{"24", "5"} {
		// 2.4 GHz is kept off on this AP: re-read it once a minute only
		if band == "24" && C != nil && !C.r24at.IsZero() && time.Since(C.r24at) < time.Minute {
			for k, v := range C.r24 {
				A.Radio[k] = v
			}
			for k, v := range C.cu24 {
				A.CU[k] = v
			}
			continue
		}
		if s, err = run("show ap dot11 " + band + "ghz summary"); err != nil {
			return nil, err
		}
		for _, m := range reR.FindAllStringSubmatch(s, -1) {
			A.Radio[atoi(m[1])] = radioNow{m[2], m[3], atoi(m[4]), atoi(m[5]), atoi(m[6])}
		}
		if s, err = run("show ap dot11 " + band + "ghz load-info"); err != nil {
			return nil, err
		}
		for _, m := range reL.FindAllStringSubmatch(s, -1) {
			A.CU[atoi(m[1])] = atoi(m[2])
		}
		if band == "24" && C != nil {
			C.r24, C.cu24, C.r24at = map[int]radioNow{}, map[int]int{}, time.Now()
			for k, v := range A.Radio {
				C.r24[k] = v
			}
			for k, v := range A.CU {
				C.cu24[k] = v
			}
		}
	}
	if s, err = run("show wlan summary"); err != nil {
		return nil, err
	}
	for _, m := range reWlan.FindAllStringSubmatch(s, -1) {
		A.WLANs = append(A.WLANs, [3]string{m[1], strings.TrimSpace(m[3]), m[4]})
		A.WLANProf[m[1]] = m[2]
	}
	wsig := fmt.Sprint(A.WLANs)
	if C != nil && C.wlanSig == wsig && time.Since(C.bssidAt) < 5*time.Minute {
		for k, v := range C.bssid {
			A.BSSID[k] = v
		}
	} else {
		if err := readBSSIDs(r, ap, A); err != nil {
			return nil, err
		}
		if C != nil {
			C.wlanSig, C.bssidAt, C.bssid = wsig, time.Now(), map[string]string{}
			for k, v := range A.BSSID {
				C.bssid[k] = v
			}
		}
	}
	if err := readRadioStats(r, ap, A, C); err != nil {
		return nil, err
	}
	A, err = collectTail(r, ap, q, A)
	if err != nil {
		return nil, err
	}
	if C == nil { // one-shot collect: network counters = current clients' counters
		new(trafficAcc).update(A)
	}
	return A, nil
}

func readBSSIDs(r Runner, ap string, A *apData) error {
	for _, band := range []string{"5", "24"} {
		s, err := r.Run("show ap name " + ap + " wlan dot11 " + band + "ghz")
		if err != nil {
			return err
		}
		slot := "-1"
		for _, line := range strings.Split(s, "\n") {
			if v := m1(reSlotID, line); v != "" {
				slot = v
				continue
			}
			if m := reBSSID.FindStringSubmatch(line); m != nil {
				A.BSSID[slot+","+m[1]] = dotmac(m[2])
			}
		}
	}
	return nil
}

func collectTail(r Runner, ap, q string, A *apData) (*apData, error) {
	run := func(c string) (string, error) { return r.Run(c) }
	s, err := run("show ap name " + ap + " ethernet statistics")
	if err != nil {
		return nil, err
	}
	if m := reEth.FindStringSubmatch(s); m != nil {
		A.EthSpeed, A.EthRx, A.EthTx = atoi(m[2]), atoi64(m[3]), atoi64(m[4])
	}
	if s, err = run("show wireless client summary"); err != nil {
		return nil, err
	}
	reC := regexp.MustCompile(`(?m)^([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}) +` + q + ` +\S+ +([0-9]+) +(\S+) +(\S+)`)
	for _, m := range reC.FindAllStringSubmatch(s, -1) {
		d, err := run("show wireless client mac-address " + m[1] + " detail")
		if err != nil {
			return nil, err
		}
		c := client{MAC: dotmac(m[1]), WID: m[2], State: m[3], Proto: m[4], RSSI: -127, VLAN: 1, Slot: 1, SS: 1}
		c.IP = m1(cdIP, d)
		if v := m1(cdRSSI, d); v != "" {
			c.RSSI = atoi(v)
		}
		c.SNR, c.Ch = atoi(m1(cdSNR, d)), atoi(m1(cdCh, d))
		c.RxB, c.TxB, c.RxP, c.TxP = atoi64(m1(cdRxB, d)), atoi64(m1(cdTxB, d)), atoi64(m1(cdRxP, d)), atoi64(m1(cdTxP, d))
		c.Rate, _ = strconv.ParseFloat(m1(cdRate, d), 64)
		if v := m1(cdSS, d); v != "" {
			c.SS = atoi(v)
		}
		if v := m1(cdMCS, d); v != "" && c.Rate == 0 {
			c.MCS = atoi(v)
			c.HasMCS = true
		}
		if v := m1(cdVLAN, d); v != "" {
			c.VLAN = atoi(v)
		}
		if mm := cdDur.FindStringSubmatch(d); mm != nil {
			c.Dur = secsOf(mm[1])
		}
		c.Host = m1(cdHost, d)
		if strings.Contains(c.Proto, "2.4") {
			c.Slot = 0
		}
		A.Clients = append(A.Clients, c)
	}
	if s, err = run("show processes cpu | include CPU"); err != nil {
		return nil, err
	}
	A.CPU = atoi(m1(reCPU, s))
	return A, nil
}
