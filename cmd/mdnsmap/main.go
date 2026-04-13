package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
)

type PortRange struct {
	Min int
	Max int
}

func parseCIDR(s string) (*net.IPNet, error) {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	return ipnet, nil
}

func parsePortRanges(s string) ([]PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("ports cannot be empty")
	}
	var out []PortRange
	parts := strings.Split(s, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			bits := strings.SplitN(p, "-", 2)
			if len(bits) != 2 {
				return nil, fmt.Errorf("invalid port range: %q", p)
			}
			a, err := strconv.Atoi(strings.TrimSpace(bits[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port in %q: %w", p, err)
			}
			b, err := strconv.Atoi(strings.TrimSpace(bits[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port in %q: %w", p, err)
			}
			if a < 1 || b < 1 || a > 65535 || b > 65535 || a > b {
				return nil, fmt.Errorf("invalid port range: %q", p)
			}
			out = append(out, PortRange{Min: a, Max: b})
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", p, err)
		}
		if v < 1 || v > 65535 {
			return nil, fmt.Errorf("invalid port: %d", v)
		}
		out = append(out, PortRange{Min: v, Max: v})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid ports")
	}
	return out, nil
}

func portInRanges(port int, ranges []PortRange) bool {
	for _, r := range ranges {
		if port >= r.Min && port <= r.Max {
			return true
		}
	}
	return false
}

// e.g. "_http._tcp" -> (service="http", proto="tcp")
var reServiceProto = regexp.MustCompile(`^_([^\.]+)\._(tcp|udp)$`)

func normalizeServiceAndProto(svc string) (service string, proto string) {
	svc = strings.TrimSuffix(svc, ".local.")
	svc = strings.TrimSuffix(svc, ".local")
	svc = strings.TrimSuffix(svc, ".")
	if m := reServiceProto.FindStringSubmatch(svc); m != nil {
		return m[1], m[2]
	}
	// fallback: best-effort strip underscores
	svc = strings.TrimPrefix(svc, "_")
	svc = strings.ReplaceAll(svc, "._tcp", "")
	svc = strings.ReplaceAll(svc, "._udp", "")
	svc = strings.ReplaceAll(svc, "_tcp", "")
	svc = strings.ReplaceAll(svc, "_udp", "")
	return svc, "tcp"
}

type ServiceAsset struct {
	Service string            `json:"service"`
	Proto   string            `json:"proto"`
	Port    int               `json:"port"`
	Name    string            `json:"name"`
	Host    string            `json:"host"`
	TTL     uint32            `json:"ttl"`
	IPv4    []string          `json:"ipv4"`
	IPv6    []string          `json:"ipv6"`
	TXT     []string          `json:"txt"`
	TXTMap  map[string]string `json:"txtMap,omitempty"`
}

type HostAsset struct {
	IP       string                  `json:"ip"`
	Services map[string][]ServiceAsset `json:"services"` // key = "port/proto service"
	PTR      []string                `json:"ptr"`
}

func ipStrings4(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, ip4.String())
		}
	}
	sort.Strings(out)
	return dedupStrings(out)
}

func ipStrings6(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		if ip == nil || ip.To4() != nil {
			continue
		}
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return dedupStrings(out)
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, 0, len(in))
	last := ""
	for i, s := range in {
		if i == 0 || s != last {
			out = append(out, s)
			last = s
		}
	}
	return out
}

func parseTXTMap(txt []string) map[string]string {
	m := make(map[string]string)
	for _, t := range txt {
		if t == "" {
			continue
		}
		if strings.Contains(t, "=") {
			kv := strings.SplitN(t, "=", 2)
			k := strings.TrimSpace(kv[0])
			v := ""
			if len(kv) == 2 {
				v = strings.TrimSpace(kv[1])
			}
			if k != "" {
				m[k] = v
			}
			continue
		}
		// boolean-style TXT entry
		m[t] = "true"
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func serviceKey(port int, proto, svc string) string {
	return fmt.Sprintf("%d/%s %s", port, strings.ToLower(proto), svc)
}

func containsIPInNet(ipnet *net.IPNet, ips []net.IP) bool {
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			if ipnet.Contains(ip4) {
				return true
			}
			continue
		}
		if ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

func pickPrimaryIP(ipnet *net.IPNet, ips []net.IP) (string, bool) {
	var v4 []string
	var v6 []string
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			if ipnet.Contains(ip4) {
				v4 = append(v4, ip4.String())
			}
		} else {
			if ipnet.Contains(ip) {
				v6 = append(v6, ip.String())
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	if len(v4) > 0 {
		return v4[0], true
	}
	if len(v6) > 0 {
		return v6[0], true
	}
	return "", false
}

func main() {
	var (
		cidr    = flag.String("cidr", "", "Target IP network in CIDR (e.g. 192.168.1.0/24)")
		ports   = flag.String("ports", "1-65535", "Port range(s): e.g. 1-1024,445,5000-5010")
		timeout = flag.Duration("timeout", 8*time.Second, "Total browse timeout")
		iface   = flag.String("iface", "", "Optional interface name (best-effort); empty = auto")
		format  = flag.String("format", "text", "Output format: text|json")
	)
	flag.Parse()

	if strings.TrimSpace(*cidr) == "" {
		fmt.Fprintln(os.Stderr, "missing required flag: --cidr")
		os.Exit(2)
	}
	ipnet, err := parseCIDR(*cidr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --cidr: %v\n", err)
		os.Exit(2)
	}
	pranges, err := parsePortRanges(*ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --ports: %v\n", err)
		os.Exit(2)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "invalid --timeout")
		os.Exit(2)
	}

	var ifaces []net.Interface
	if strings.TrimSpace(*iface) != "" {
		all, _ := net.Interfaces()
		for _, it := range all {
			if strings.EqualFold(it.Name, strings.TrimSpace(*iface)) {
				ifaces = append(ifaces, it)
				break
			}
		}
	}

	var resolver *zeroconf.Resolver
	if len(ifaces) > 0 {
		resolver, err = zeroconf.NewResolver(zeroconf.SelectIfaces(ifaces))
	} else {
		resolver, err = zeroconf.NewResolver()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "create resolver failed: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	assetsByIP := map[string]*HostAsset{}
	ptrSet := map[string]struct{}{}

	// Step 1: enumerate all service types
	servicesCh := make(chan *zeroconf.ServiceEntry, 64)
	go func() {
		_ = resolver.Browse(ctx, "_services._dns-sd._udp", "local.", servicesCh)
	}()

	serviceTypes := map[string]struct{}{}
	for {
		select {
		case <-ctx.Done():
			goto TYPES_DONE
		case e, ok := <-servicesCh:
			if !ok {
				goto TYPES_DONE
			}
			if e == nil {
				continue
			}
			for _, s := range e.Text {
				// PTR payload often appears in Text for this meta-service
				s = strings.TrimSpace(s)
				if s != "" && strings.Contains(s, "._") {
					serviceTypes[s] = struct{}{}
				}
			}
			// Some versions fill Instance/Service; also capture Service field.
			if strings.Contains(e.Service, "._") {
				serviceTypes[e.Service] = struct{}{}
			}
		}
	}
TYPES_DONE:

	// If meta-enumeration yielded nothing, still try a small common set.
	if len(serviceTypes) == 0 {
		for _, s := range []string{
			"_http._tcp", "_workstation._tcp", "_smb._tcp", "_device-info._tcp", "_afpovertcp._tcp",
		} {
			serviceTypes[s] = struct{}{}
		}
	}

	// Step 2: browse each service type and collect entries
	ctx2, cancel2 := context.WithTimeout(context.Background(), *timeout)
	defer cancel2()

	typeList := make([]string, 0, len(serviceTypes))
	for s := range serviceTypes {
		typeList = append(typeList, s)
	}
	sort.Strings(typeList)

	for _, st := range typeList {
		ptrSet[st+".local"] = struct{}{}

		ch := make(chan *zeroconf.ServiceEntry, 128)
		go func(service string) {
			_ = resolver.Browse(ctx2, service, "local.", ch)
			close(ch)
		}(st)

		for e := range ch {
			if e == nil {
				continue
			}
			if e.Port <= 0 || e.Port > 65535 {
				continue
			}
			if !portInRanges(e.Port, pranges) {
				continue
			}
			if !containsIPInNet(ipnet, append(e.AddrIPv4, e.AddrIPv6...)) {
				continue
			}
			ip, ok := pickPrimaryIP(ipnet, append(e.AddrIPv4, e.AddrIPv6...))
			if !ok {
				continue
			}

			service, proto := normalizeServiceAndProto(st)
			key := serviceKey(e.Port, proto, service)

			ha := assetsByIP[ip]
			if ha == nil {
				ha = &HostAsset{
					IP:       ip,
					Services: map[string][]ServiceAsset{},
				}
				assetsByIP[ip] = ha
			}

			sa := ServiceAsset{
				Service: service,
				Proto:   proto,
				Port:    e.Port,
				Name:    e.Instance,
				Host:    strings.TrimSuffix(e.HostName, "."),
				TTL:     e.TTL,
				IPv4:    ipStrings4(e.AddrIPv4),
				IPv6:    ipStrings6(e.AddrIPv6),
				TXT:     append([]string(nil), e.Text...),
				TXTMap:  parseTXTMap(e.Text),
			}
			ha.Services[key] = append(ha.Services[key], sa)
		}
	}

	// finalize PTR answers
	ptrs := make([]string, 0, len(ptrSet))
	for p := range ptrSet {
		ptrs = append(ptrs, p)
	}
	sort.Strings(ptrs)
	for _, ha := range assetsByIP {
		ha.PTR = ptrs
	}

	// output
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		out := make([]*HostAsset, 0, len(assetsByIP))
		for _, ha := range assetsByIP {
			out = append(out, ha)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	default:
		printText(assetsByIP)
	}
}

func printText(assetsByIP map[string]*HostAsset) {
	ips := make([]string, 0, len(assetsByIP))
	for ip := range assetsByIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	for idx, ip := range ips {
		ha := assetsByIP[ip]
		if ha == nil {
			continue
		}
		if idx > 0 {
			fmt.Println()
		}
		fmt.Printf("ip: %s\n", ha.IP)
		fmt.Println("services:")

		keys := make([]string, 0, len(ha.Services))
		for k := range ha.Services {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			pi := strings.SplitN(keys[i], "/", 2)
			pj := strings.SplitN(keys[j], "/", 2)
			ai, _ := strconv.Atoi(pi[0])
			aj, _ := strconv.Atoi(pj[0])
			if ai != aj {
				return ai < aj
			}
			return keys[i] < keys[j]
		})

		for _, k := range keys {
			list := ha.Services[k]
			if len(list) == 0 {
				continue
			}
			// print each discovered instance under same key
			for _, s := range list {
				fmt.Printf("%s:\n", k)
				if s.Name != "" {
					fmt.Printf("Name=%s\n", s.Name)
				}
				if len(s.IPv4) > 0 {
					fmt.Printf("IPv4=%s\n", strings.Join(s.IPv4, ","))
				}
				if len(s.IPv6) > 0 {
					fmt.Printf("IPv6=%s\n", strings.Join(s.IPv6, ","))
				}
				if s.Host != "" {
					fmt.Printf("Hostname=%s\n", s.Host)
				}
				if s.TTL != 0 {
					fmt.Printf("TTL=%d\n", s.TTL)
				}
				// Deep banner: print TXT as key=value list (stable ordering)
				if len(s.TXTMap) > 0 {
					txtKeys := make([]string, 0, len(s.TXTMap))
					for tk := range s.TXTMap {
						txtKeys = append(txtKeys, tk)
					}
					sort.Strings(txtKeys)
					for _, tk := range txtKeys {
						fmt.Printf("%s=%s\n", tk, s.TXTMap[tk])
					}
				} else if len(s.TXT) > 0 {
					for _, t := range s.TXT {
						fmt.Println(t)
					}
				}
			}
		}

		fmt.Println("answers:")
		fmt.Println("PTR:")
		for _, p := range ha.PTR {
			// keep example-like formatting (no leading underscores removed)
			fmt.Println(p)
		}
	}
}

