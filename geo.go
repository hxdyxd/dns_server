package main

import (
	_ "embed"
	"encoding/binary"
	"net"
	"sort"
	"strings"
	"sync"
)

// 境内地址库，只用于分流判断，不参与域名名单维护。
// IPv4 来自 17mon/china_ip_list，IPv6 来自 gaoyifan/china-operator-ip。
//
//go:embed data/cn4.txt
var cn4Raw string

//go:embed data/cn6.txt
var cn6Raw string

type v4range struct{ start, end uint32 }
type v6range struct{ start, end [2]uint64 }

var (
	cnOnce sync.Once
	cn4    []v4range
	cn6    []v6range
)

func loadChinaNets() {
	cn4 = parseV4(cn4Raw)
	cn6 = parseV6(cn6Raw)
}

func ipInChina(ip net.IP) bool {
	if ip == nil {
		return false
	}
	cnOnce.Do(loadChinaNets)
	if v4 := ip.To4(); v4 != nil {
		n := binary.BigEndian.Uint32(v4)
		i := sort.Search(len(cn4), func(i int) bool { return cn4[i].start > n })
		if i == 0 {
			return false
		}
		r := cn4[i-1]
		return n >= r.start && n <= r.end
	}
	v6 := ip.To16()
	if v6 == nil {
		return false
	}
	n := v6key(v6)
	i := sort.Search(len(cn6), func(i int) bool { return cmp128(cn6[i].start, n) > 0 })
	if i == 0 {
		return false
	}
	r := cn6[i-1]
	return cmp128(n, r.start) >= 0 && cmp128(n, r.end) <= 0
}

func parseV4(raw string) []v4range {
	var out []v4range
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, ipnet, err := net.ParseCIDR(line)
		if err != nil || ipnet.IP.To4() == nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 || ones < 0 || ones > 32 {
			continue
		}
		start := binary.BigEndian.Uint32(ipnet.IP.To4())
		var end uint32
		if ones == 0 {
			end = ^uint32(0)
		} else {
			end = start + (uint32(1) << (32 - ones)) - 1
		}
		out = append(out, v4range{start, end})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return mergeV4(out)
}

func mergeV4(in []v4range) []v4range {
	if len(in) == 0 {
		return nil
	}
	out := []v4range{in[0]}
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if r.start <= last.end || r.start == last.end+1 {
			if r.end > last.end {
				last.end = r.end
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func parseV6(raw string) []v6range {
	var out []v6range
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, ipnet, err := net.ParseCIDR(line)
		if err != nil || ipnet.IP.To4() != nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 128 || ones < 0 || ones > 128 {
			continue
		}
		start := v6key(ipnet.IP.Mask(ipnet.Mask).To16())
		out = append(out, v6range{start, v6end(start, ones)})
	}
	sort.Slice(out, func(i, j int) bool { return cmp128(out[i].start, out[j].start) < 0 })
	return mergeV6(out)
}

func mergeV6(in []v6range) []v6range {
	if len(in) == 0 {
		return nil
	}
	out := []v6range{in[0]}
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if cmp128(r.start, last.end) <= 0 || v6next(last.end) == r.start {
			if cmp128(r.end, last.end) > 0 {
				last.end = r.end
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func v6key(ip net.IP) [2]uint64 {
	return [2]uint64{
		binary.BigEndian.Uint64(ip[:8]),
		binary.BigEndian.Uint64(ip[8:]),
	}
}

func v6end(start [2]uint64, ones int) [2]uint64 {
	end := start
	host := 128 - ones
	if host <= 0 {
		return end
	}
	if host >= 64 {
		end[1] = ^uint64(0)
		hb := host - 64
		if hb >= 64 {
			end[0] = ^uint64(0)
		} else if hb > 0 {
			end[0] |= (uint64(1) << hb) - 1
		}
		return end
	}
	end[1] |= (uint64(1) << host) - 1
	return end
}

func v6next(v [2]uint64) [2]uint64 {
	if v[1] != ^uint64(0) {
		v[1]++
		return v
	}
	v[1] = 0
	v[0]++
	return v
}

func cmp128(a, b [2]uint64) int {
	if a[0] < b[0] {
		return -1
	}
	if a[0] > b[0] {
		return 1
	}
	if a[1] < b[1] {
		return -1
	}
	if a[1] > b[1] {
		return 1
	}
	return 0
}
