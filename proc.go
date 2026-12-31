package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

var unitNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:\\-]*\.service$`)

type socketEntry struct {
	Family int
	Bind   net.IP
	Port   int
	Inode  uint64
	UID    uint32
}

type listener struct {
	Family    int
	Bind      net.IP
	Port      int
	Inode     uint64
	PID       int
	Comm      string
	StartTime uint64
	Unit      string
	Cgroup    string
}

type procStats struct {
	Comm      string
	StartTime uint64
	Unit      string
	Cgroup    string
}

// parseProcNetTCP parses /proc/net/tcp (or tcp6) and keeps LISTEN sockets
// owned by uid.
func parseProcNetTCP(r io.Reader, ipv6 bool, uid uint32) ([]socketEntry, error) {
	var out []socketEntry
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			continue
		}
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		if f[3] != "0A" { // TCP_LISTEN
			continue
		}
		u, err := strconv.ParseUint(f[7], 10, 32)
		if err != nil || uint32(u) != uid {
			continue
		}
		addrHex, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		ip, err := decodeProcIP(addrHex, ipv6)
		if err != nil {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			continue
		}
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil {
			continue
		}
		family := 4
		if ipv6 {
			family = 6
		}
		out = append(out, socketEntry{Family: family, Bind: ip, Port: int(port), Inode: inode, UID: uint32(u)})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeProcIP(hexAddr string, ipv6 bool) (net.IP, error) {
	if !ipv6 {
		if len(hexAddr) != 8 {
			return nil, fmt.Errorf("bad ipv4 address length %d", len(hexAddr))
		}
		v, err := strconv.ParseUint(hexAddr, 16, 32)
		if err != nil {
			return nil, err
		}
		// Stored in host byte order (little-endian on x86).
		return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)), nil
	}
	if len(hexAddr) != 32 {
		return nil, fmt.Errorf("bad ipv6 address length %d", len(hexAddr))
	}
	ip := make(net.IP, 16)
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(hexAddr[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return nil, err
		}
		// Each 32-bit word is little-endian in /proc/net/tcp6.
		ip[i*4+0] = byte(v)
		ip[i*4+1] = byte(v >> 8)
		ip[i*4+2] = byte(v >> 16)
		ip[i*4+3] = byte(v >> 24)
	}
	return ip, nil
}

func unitFromCgroup(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || !strings.Contains(path, "user@") {
		return ""
	}
	parts := strings.Split(path, "/")
	last := parts[len(parts)-1]
	if !unitNameRE.MatchString(last) {
		return ""
	}
	if strings.HasPrefix(last, "user@") {
		return ""
	}
	return last
}

func readCgroupUnit(pid int) (string, string) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "0::") {
			path := strings.TrimPrefix(line, "0::")
			return unitFromCgroup(path), path
		}
	}
	return "", ""
}

func ownUnitName() string {
	unit, _ := readCgroupUnit(os.Getpid())
	return unit
}

func readProcStat(pid int) (state byte, start uint64, err error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, err
	}
	s := string(data)
	i := strings.LastIndex(s, ")")
	if i < 0 || i+2 > len(s) {
		return 0, 0, errors.New("malformed /proc stat")
	}
	f := strings.Fields(s[i+1:])
	// f[0] is field 3 (state); starttime is field 22, so index 19.
	if len(f) < 20 {
		return 0, 0, errors.New("short /proc stat")
	}
	if len(f[0]) == 0 {
		return 0, 0, errors.New("empty state")
	}
	start, err = strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	return f[0][0], start, nil
}

func procStartTime(pid int) (uint64, error) {
	_, start, err := readProcStat(pid)
	return start, err
}

func procStatsFor(pid int) (procStats, error) {
	commBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return procStats{}, err
	}
	_, start, err := readProcStat(pid)
	if err != nil {
		return procStats{}, err
	}
	unit, cgroup := readCgroupUnit(pid)
	return procStats{
		Comm:      strings.TrimSpace(string(commBytes)),
		StartTime: start,
		Unit:      unit,
		Cgroup:    cgroup,
	}, nil
}

func processOwnedBy(pid int, uid uint32) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			f := strings.Fields(line[4:])
			if len(f) == 0 {
				return false
			}
			u, err := strconv.ParseUint(f[0], 10, 32)
			return err == nil && uint32(u) == uid
		}
	}
	return false
}

// scanListeners returns every TCP LISTEN socket owned by uid, along with the
// process holding it. Only processes owned by uid are visible to us, which
// intentionally excludes root/system services.
func scanListeners(uid uint32) ([]listener, error) {
	entries := make([]socketEntry, 0, 16)
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		es, err := parseProcNetTCP(f, strings.HasSuffix(name, "6"), uid)
		f.Close()
		if err != nil {
			return nil, err
		}
		entries = append(entries, es...)
	}
	if len(entries) == 0 {
		return nil, nil
	}

	wanted := make(map[uint64]bool, len(entries))
	for _, e := range entries {
		if e.Inode == 0 {
			continue
		}
		wanted[e.Inode] = true
	}
	holders := make(map[uint64][]int)

	procDirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	for _, d := range procDirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid <= 0 {
			continue
		}
		info, err := os.Stat(filepath.Join("/proc", d.Name()))
		if err != nil {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uid {
			continue
		}
		fdDir, err := os.Open(filepath.Join("/proc", d.Name(), "fd"))
		if err != nil {
			continue
		}
		fds, _ := fdDir.Readdirnames(-1)
		fdDir.Close()
		seen := map[uint64]bool{}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join("/proc", d.Name(), "fd", fd))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode, err := strconv.ParseUint(link[len("socket:["):len(link)-1], 10, 64)
			if err != nil || !wanted[inode] || seen[inode] {
				continue
			}
			seen[inode] = true
			holders[inode] = append(holders[inode], pid)
		}
	}

	statsCache := map[int]procStats{}
	getStats := func(pid int) (procStats, error) {
		if st, ok := statsCache[pid]; ok {
			return st, nil
		}
		st, err := procStatsFor(pid)
		if err != nil {
			return procStats{}, err
		}
		statsCache[pid] = st
		return st, nil
	}

	var out []listener
	for _, e := range entries {
		pids := holders[e.Inode]
		if len(pids) == 0 {
			continue
		}
		// If several processes share one listening socket (pre-fork servers),
		// pick the oldest holder, which is usually the supervisor.
		sort.Slice(pids, func(i, j int) bool {
			si, ei := getStats(pids[i])
			sj, ej := getStats(pids[j])
			if ei == nil && ej == nil && si.StartTime != sj.StartTime {
				return si.StartTime < sj.StartTime
			}
			if ei != nil && ej == nil {
				return false
			}
			if ei == nil && ej != nil {
				return true
			}
			return pids[i] < pids[j]
		})
		var chosen int
		var st procStats
		for _, pid := range pids {
			s, err := getStats(pid)
			if err == nil {
				chosen = pid
				st = s
				break
			}
		}
		if chosen == 0 {
			continue
		}
		out = append(out, listener{
			Family:    e.Family,
			Bind:      e.Bind,
			Port:      e.Port,
			Inode:     e.Inode,
			PID:       chosen,
			Comm:      st.Comm,
			StartTime: st.StartTime,
			Unit:      st.Unit,
			Cgroup:    st.Cgroup,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].PID != out[j].PID {
			return out[i].PID < out[j].PID
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Bind.String() < out[j].Bind.String()
	})
	return out, nil
}
