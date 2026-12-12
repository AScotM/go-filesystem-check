// SPDX-License-Identifier: GPL-3.0-only
// go-filesystem-check: read-only Linux storage diagnostics.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "2.0.0"
const (
	pass     = "PASS"
	warn     = "WARN"
	critical = "CRITICAL"
	unknown  = "UNKNOWN"
	skipped  = "SKIPPED"
)

type Threshold struct{ Warn, Critical float64 }
type Config struct {
	Capacity, Inodes, Descriptors, Temperature             Threshold
	Timeout, Watch                                         time.Duration
	Mount, Exclude                                         string
	JSON, Metrics, Smart, Color, Verbose, Doctor, SelfTest bool
}
type Check struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Mount struct {
	ID      string `json:"id"`
	Device  string `json:"device"`
	Root    string `json:"root"`
	Path    string `json:"path"`
	Type    string `json:"type"`
	Source  string `json:"source"`
	Options string `json:"options"`
}
type Usage struct {
	Mount        Mount    `json:"mount"`
	Total        uint64   `json:"total_bytes"`
	Used         uint64   `json:"used_bytes"`
	Available    uint64   `json:"available_bytes"`
	Reserved     uint64   `json:"reserved_bytes"`
	Percent      *float64 `json:"used_percent"`
	InodePercent *float64 `json:"inode_percent"`
}
type Device struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Virtual     bool     `json:"virtual"`
	Bytes       uint64   `json:"bytes"`
	Temperature *float64 `json:"temperature_celsius"`
	SMART       *bool    `json:"smart_passed"`
}
type Report struct {
	Version   string         `json:"version"`
	Timestamp time.Time      `json:"timestamp"`
	Host      string         `json:"hostname"`
	Duration  string         `json:"duration"`
	Status    string         `json:"status"`
	Mounts    []Usage        `json:"filesystems"`
	Devices   []Device       `json:"block_devices"`
	Checks    []Check        `json:"checks"`
	Counts    map[string]int `json:"counts"`
}

// Mountinfo uses octal escapes for whitespace and backslashes.
func unescape(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

func parseMount(line string) (Mount, error) {
	a, b, ok := strings.Cut(line, " - ")
	left, right := strings.Fields(a), strings.Fields(b)
	if !ok || len(left) < 6 || len(right) < 3 {
		return Mount{}, errors.New("malformed mountinfo record")
	}
	return Mount{ID: left[0], Device: left[2], Root: unescape(left[3]), Path: unescape(left[4]), Options: left[5], Type: right[0], Source: unescape(right[1])}, nil
}

func readMounts() ([]Mount, error) {
	f, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	var mounts []Mount
	for scanner.Scan() {
		m, e := parseMount(scanner.Text())
		if e != nil {
			return mounts, e
		}
		mounts = append(mounts, m)
	}
	return mounts, scanner.Err()
}

func percentage(n, d uint64) *float64 {
	if d == 0 {
		return nil
	}
	v := 100 * float64(n) / float64(d)
	return &v
}

func classify(v *float64, t Threshold) string {
	if v == nil {
		return unknown
	}
	if *v >= t.Critical {
		return critical
	}
	if *v >= t.Warn {
		return warn
	}
	return pass
}

func validThreshold(t Threshold, max float64) bool {
	return !math.IsNaN(t.Warn) && !math.IsNaN(t.Critical) && t.Warn >= 0 && t.Warn < t.Critical && t.Critical <= max
}

func usage(m Mount) (Usage, error) {
	var s syscall.Statfs_t
	u := Usage{Mount: m}
	if e := syscall.Statfs(m.Path, &s); e != nil {
		return u, e
	}
	if s.Bfree > s.Blocks || s.Bavail > s.Bfree || s.Ffree > s.Files {
		return u, errors.New("inconsistent filesystem counters")
	}
	size := uint64(s.Frsize)
	if size == 0 {
		size = uint64(s.Bsize)
	}
	if size == 0 || s.Blocks > math.MaxUint64/size {
		return u, errors.New("invalid block size or overflow")
	}
	u.Total = s.Blocks * size
	u.Used = (s.Blocks - s.Bfree) * size
	u.Available = s.Bavail * size
	u.Reserved = (s.Bfree - s.Bavail) * size
	u.Percent = percentage(u.Used, u.Used+u.Available)
	u.InodePercent = percentage(s.Files-s.Ffree, s.Files)
	return u, nil
}

func (r *Report) add(name, target, status, detail string) {
	r.Checks = append(r.Checks, Check{name, target, status, detail})
}
func (r *Report) finish() {
	r.Counts = map[string]int{pass: 0, warn: 0, critical: 0, unknown: 0, skipped: 0}
	for _, c := range r.Checks {
		r.Counts[c.Status]++
	}
	r.Status = pass
	for _, s := range []string{unknown, warn, critical} {
		if r.Counts[s] > 0 {
			r.Status = s
		}
	}
}
func percentText(v *float64) string {
	if v == nil {
		return "unavailable"
	}
	return fmt.Sprintf("%.2f%%", *v)
}
func excluded(s, list string) bool {
	for _, x := range strings.Split(list, ",") {
		if s == strings.TrimSpace(x) {
			return true
		}
	}
	return false
}

func collectMounts(ctx context.Context, c Config, r *Report) {
	mounts, e := readMounts()
	if e != nil {
		r.add("mount discovery", "", unknown, e.Error())
		return
	}
	// The last record at a mountpoint is retained to avoid duplicate rows.
	last := map[string]string{}
	for _, m := range mounts {
		last[m.Path] = m.ID
	}
	for _, m := range mounts {
		if ctx.Err() != nil {
			r.add("mount discovery", "", unknown, ctx.Err().Error())
			return
		}
		if last[m.Path] != m.ID || (c.Mount != "" && m.Path != c.Mount) || excluded(m.Type, c.Exclude) {
			continue
		}
		u, e := usage(m)
		if e != nil {
			r.add("capacity", m.Path, unknown, e.Error())
			continue
		}
		r.Mounts = append(r.Mounts, u)
		r.add("capacity", m.Path, classify(u.Percent, c.Capacity), percentText(u.Percent))
		r.add("inodes", m.Path, classify(u.InodePercent, c.Inodes), percentText(u.InodePercent))
	}
	if len(r.Mounts) == 0 {
		r.add("mount discovery", c.Mount, unknown, "no eligible filesystems measured")
	}
}

func readNumber(path string) (uint64, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return 0, e
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}
func discoverDevices() ([]Device, error) {
	entries, e := os.ReadDir("/sys/class/block")
	if e != nil {
		return nil, e
	}
	result := []Device{}
	for _, entry := range entries {
		name := entry.Name()
		base := filepath.Join("/sys/class/block", name)
		if _, e := os.Stat(filepath.Join(base, "partition")); e == nil {
			continue
		}
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
			continue
		}
		resolved, e := filepath.EvalSymlinks(base)
		if e != nil {
			continue
		}
		sectors, e := readNumber(filepath.Join(base, "size"))
		if e != nil || sectors > math.MaxUint64/512 {
			continue
		}
		virtual := strings.Contains(resolved, "/virtual/") || strings.HasPrefix(name, "vd") || strings.Contains(resolved, "/virtio")
		kind := "disk"
		if virtual {
			kind = "virtual/logical"
		}
		result = append(result, Device{Name: name, Kind: kind, Virtual: virtual, Bytes: sectors * 512})
	}
	return result, nil
}

// Commands are selected internally, never constructed from shell input.
// Output is bounded; a truncated response is not interpreted as success.
type limitedBuffer struct {
	bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - b.Len()
	if len(p) > remaining {
		b.truncated = true
		p = p[:remaining]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}
func command(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, int, error) {
	if name != "smartctl" && name != "dmesg" {
		return nil, -1, errors.New("unsupported command")
	}
	var path string
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		p := filepath.Join(dir, name)
		if s, e := os.Stat(p); e == nil && s.Mode().IsRegular() && s.Mode()&0111 != 0 {
			path = p
			break
		}
	}
	if path == "" {
		return nil, -1, fmt.Errorf("%s unavailable", name)
	}
	child, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(child, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out := &limitedBuffer{limit: 4 * 1024 * 1024}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	e := cmd.Run()
	if child.Err() != nil {
		return nil, -1, child.Err()
	}
	if out.truncated {
		return nil, -1, errors.New("command output exceeded limit")
	}
	if e == nil {
		return out.Bytes(), 0, nil
	}
	var exit *exec.ExitError
	if errors.As(e, &exit) {
		return out.Bytes(), exit.ExitCode(), nil
	}
	return nil, -1, e
}

type SmartData struct {
	Health *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current *float64 `json:"current"`
	} `json:"temperature"`
}

func interpretSmart(data []byte, code int) (SmartData, string, string) {
	var s SmartData
	if e := json.Unmarshal(data, &s); e != nil {
		return s, unknown, "invalid SMART JSON"
	}
	if code < 0 || code&7 != 0 {
		return s, unknown, "SMART command or device access failed"
	}
	if code&8 != 0 || (s.Health != nil && s.Health.Passed != nil && !*s.Health.Passed) {
		return s, critical, "SMART health failure"
	}
	if code&0xf0 != 0 {
		return s, warn, "SMART attributes or error logs report issues"
	}
	if s.Health == nil || s.Health.Passed == nil {
		return s, unknown, "health telemetry unavailable"
	}
	return s, pass, "SMART health reports passed"
}
func collectDevices(ctx context.Context, c Config, r *Report) {
	devices, e := discoverDevices()
	if e != nil {
		r.add("block discovery", "", unknown, e.Error())
		return
	}
	r.Devices = devices
	if len(devices) == 0 {
		r.add("block discovery", "", unknown, "no eligible block devices")
	}
	if !c.Smart {
		r.add("SMART", "", skipped, "enable with --smart")
		return
	}
	for i := range r.Devices {
		d := &r.Devices[i]
		if ctx.Err() != nil {
			r.add("SMART", d.Name, unknown, ctx.Err().Error())
			continue
		}
		if d.Virtual {
			r.add("SMART", d.Name, skipped, "virtual or logical device")
			continue
		}
		data, code, e := command(ctx, c.Timeout, "smartctl", "-j", "-H", "-A", "/dev/"+d.Name)
		if e != nil {
			r.add("SMART", d.Name, unknown, e.Error())
			continue
		}
		s, status, detail := interpretSmart(data, code)
		r.add("SMART", d.Name, status, detail)
		if code < 0 || code&7 != 0 {
			continue
		}
		if s.Health != nil {
			d.SMART = s.Health.Passed
		}
		if s.Temperature != nil {
			d.Temperature = s.Temperature.Current
		}
		r.add("temperature", d.Name, classify(d.Temperature, c.Temperature), temperatureText(d.Temperature))
	}
}
func temperatureText(v *float64) string {
	if v == nil {
		return "unavailable"
	}
	return fmt.Sprintf("%.1f C", *v)
}
func parseDescriptors(s string) (*float64, error) {
	f := strings.Fields(s)
	if len(f) != 3 {
		return nil, errors.New("invalid file-nr record")
	}
	var n [3]uint64
	for i := range n {
		v, e := strconv.ParseUint(f[i], 10, 64)
		if e != nil {
			return nil, e
		}
		n[i] = v
	}
	if n[1] > n[0] || n[2] == 0 {
		return nil, errors.New("invalid descriptor counters")
	}
	return percentage(n[0]-n[1], n[2]), nil
}
func collectDescriptors(c Config, r *Report) {
	b, e := os.ReadFile("/proc/sys/fs/file-nr")
	if e != nil {
		r.add("file descriptors", "kernel", unknown, e.Error())
		return
	}
	v, e := parseDescriptors(string(b))
	if e != nil {
		r.add("file descriptors", "kernel", unknown, e.Error())
		return
	}
	r.add("file descriptors", "kernel", classify(v, c.Descriptors), percentText(v))
}
func storageError(line string) bool {
	s := strings.ToLower(line)
	for _, pattern := range []string{"i/o error", "buffer i/o", "blk_update_request", "ext4-fs error", "xfs corruption", "metadata corruption", "nvme controller is down", "btrfs error"} {
		if strings.Contains(s, pattern) {
			return true
		}
	}
	return false
}
func collectKernel(ctx context.Context, c Config, r *Report) {
	b, code, e := command(ctx, c.Timeout, "dmesg", "--kernel", "--level=err,warn")
	if e != nil {
		r.add("kernel storage log", "", unknown, e.Error())
		return
	}
	if code != 0 {
		r.add("kernel storage log", "", unknown, "dmesg failed or access denied")
		return
	}
	count := 0
	for _, line := range strings.Split(string(b), "\n") {
		if storageError(line) {
			count++
			if count <= 20 {
				r.add("kernel storage event", "", warn, line)
			}
		}
	}
	if count == 0 {
		r.add("kernel storage log", "", pass, "no matching events in accessible kernel ring buffer")
	} else {
		r.add("kernel storage log", "", warn, fmt.Sprintf("%d matching events (historical events possible)", count))
	}
}
func scan(ctx context.Context, c Config) Report {
	start := time.Now()
	host, _ := os.Hostname()
	r := Report{Version: version, Timestamp: start.UTC(), Host: host, Mounts: []Usage{}, Devices: []Device{}, Checks: []Check{}}
	collectMounts(ctx, c, &r)
	collectDescriptors(c, &r)
	collectDevices(ctx, c, &r)
	collectKernel(ctx, c, &r)
	r.add("offline integrity", "", skipped, "no filesystem checker executed; offline verification is separate")
	r.Duration = time.Since(start).Round(time.Millisecond).String()
	r.finish()
	return r
}
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
}
func paint(s, status string, color bool) string {
	if !color {
		return s
	}
	codes := map[string]string{pass: "32", warn: "33", critical: "31", unknown: "36", skipped: "90"}
	return "\033[" + codes[status] + "m" + s + "\033[0m"
}
func bar(v *float64) string {
	if v == nil {
		return strings.Repeat("·", 24)
	}
	n := int(math.Max(0, math.Min(24, *v*24/100)))
	return strings.Repeat("█", n) + strings.Repeat("░", 24-n)
}
func gib(n uint64) string { return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30)) }
func terminal(r Report, c Config) {
	fmt.Printf("\nSTORAGE OBSERVATORY / %s\n%s | %s | %s\n", version, safeText(r.Host), r.Timestamp.Format(time.RFC3339), r.Duration)
	fmt.Println(strings.Repeat("─", 72))
	fmt.Printf("FILESYSTEMS %d   BLOCK DEVICES %d   STATUS %s\n", len(r.Mounts), len(r.Devices), paint(r.Status, r.Status, c.Color))
	for _, u := range r.Mounts {
		fmt.Printf("\n%s [%s] %s\n", safeText(u.Mount.Path), safeText(u.Mount.Type), safeText(u.Mount.Source))
		fmt.Printf("  %s %s  %s available / %s total\n", bar(u.Percent), percentText(u.Percent), gib(u.Available), gib(u.Total))
		fmt.Printf("  Inodes: %s  Reserved: %s\n", percentText(u.InodePercent), gib(u.Reserved))
	}
	fmt.Println("\nBLOCK DEVICES")
	for _, d := range r.Devices {
		fmt.Printf("  %-16s %-16s %s  %s\n", safeText(d.Name), d.Kind, gib(d.Bytes), temperatureText(d.Temperature))
	}
	fmt.Println("\nDIAGNOSTICS")
	for _, check := range r.Checks {
		if !c.Verbose && check.Status == pass && (check.Name == "capacity" || check.Name == "inodes") {
			continue
		}
		fmt.Printf("  %-8s %-22s %s %s\n", paint(check.Status, check.Status, c.Color), check.Name, safeText(check.Target), safeText(check.Detail))
	}
	fmt.Printf("\nPASS %d | WARN %d | CRITICAL %d | UNKNOWN %d | SKIPPED %d\n", r.Counts[pass], r.Counts[warn], r.Counts[critical], r.Counts[unknown], r.Counts[skipped])
}
func metrics(r Report) {
	for _, u := range r.Mounts {
		label := fmt.Sprintf("mount=%q,device=%q", u.Mount.Path, u.Mount.Device)
		fmt.Printf("filesystem_capacity_bytes{%s} %d\nfilesystem_available_bytes{%s} %d\n", label, u.Total, label, u.Available)
		if u.Percent != nil {
			fmt.Printf("filesystem_used_percent{%s} %g\n", label, *u.Percent)
		}
		if u.InodePercent != nil {
			fmt.Printf("filesystem_inode_used_percent{%s} %g\n", label, *u.InodePercent)
		}
	}
	for _, s := range []string{pass, warn, critical, unknown, skipped} {
		fmt.Printf("filesystem_check_count{status=%q} %d\n", s, r.Counts[s])
	}
}
func options() Config {
	c := Config{}
	flag.Float64Var(&c.Capacity.Warn, "disk-warn", 85, "capacity warning percent")
	flag.Float64Var(&c.Capacity.Critical, "disk-critical", 95, "capacity critical percent")
	flag.Float64Var(&c.Inodes.Warn, "inode-warn", 85, "inode warning percent")
	flag.Float64Var(&c.Inodes.Critical, "inode-critical", 95, "inode critical percent")
	flag.Float64Var(&c.Descriptors.Warn, "fd-warn", 85, "descriptor warning percent")
	flag.Float64Var(&c.Descriptors.Critical, "fd-critical", 95, "descriptor critical percent")
	flag.Float64Var(&c.Temperature.Warn, "temp-warn", 50, "temperature warning Celsius")
	flag.Float64Var(&c.Temperature.Critical, "temp-critical", 60, "temperature critical Celsius")
	flag.DurationVar(&c.Timeout, "timeout", 15*time.Second, "external command timeout")
	flag.DurationVar(&c.Watch, "watch", 0, "repeat interval")
	flag.StringVar(&c.Mount, "mount", "", "exact mountpoint")
	flag.StringVar(&c.Exclude, "exclude", "tmpfs,devtmpfs,proc,sysfs,devpts,cgroup,cgroup2,overlay,aufs,nfs,nfs4,cifs,smb3,autofs,mqueue,securityfs,debugfs,tracefs,pstore,configfs,hugetlbfs,fusectl,bpf,ramfs,efivarfs,binfmt_misc,rpc_pipefs,nsfs", "comma-separated filesystem types")
	flag.BoolVar(&c.JSON, "json", false, "JSON report")
	flag.BoolVar(&c.Metrics, "prometheus", false, "Prometheus text output")
	flag.BoolVar(&c.Smart, "smart", false, "opt in to SMART queries")
	flag.BoolVar(&c.Verbose, "verbose", false, "show all checks")
	flag.BoolVar(&c.Doctor, "doctor", false, "check diagnostic prerequisites")
	flag.BoolVar(&c.SelfTest, "self-test", false, "run internal regression tests")
	noColor := flag.Bool("no-color", false, "disable ANSI colors")
	ver := flag.Bool("version", false, "print version")
	flag.Parse()
	if *ver {
		fmt.Println(version)
		os.Exit(0)
	}
	st, _ := os.Stdout.Stat()
	c.Color = !*noColor && os.Getenv("NO_COLOR") == "" && st != nil && st.Mode()&os.ModeCharDevice != 0
	return c
}
func doctor() {
	for _, p := range []string{"/proc/self/mountinfo", "/proc/sys/fs/file-nr", "/sys/class/block", "/usr/sbin/smartctl", "/usr/bin/dmesg"} {
		_, e := os.Stat(p)
		fmt.Printf("%-30s %v\n", p, e == nil)
	}
	fmt.Println("Availability does not establish access permissions.")
}
func selfTest() int {
	m, e := parseMount(`42 1 8:1 / /a\040b rw - xfs /dev/sda1 rw`)
	v, _ := parseDescriptors("100 20 1000")
	_, s, _ := interpretSmart([]byte(`{"smart_status":{"passed":true}}`), 0)
	_, bad, _ := interpretSmart([]byte(`{"smart_status":{"passed":true}}`), 2)
	_, fail, _ := interpretSmart([]byte(`{"smart_status":{"passed":false}}`), 8)
	r := Report{}
	r.add("a", "", critical, "")
	r.add("b", "", unknown, "")
	r.finish()
	tests := []struct {
		name string
		ok   bool
	}{{"mount escapes", e == nil && m.Path == "/a b"}, {"descriptor arithmetic", v != nil && *v == 8}, {"SMART pass", s == pass}, {"SMART access failure", bad == unknown}, {"SMART failure", fail == critical}, {"summary precedence", r.Status == critical && r.Counts[critical] == 1}, {"exact exclusions", !excluded("nfs4", "nfs")}, {"zero denominator", percentage(1, 0) == nil}, {"threshold boundary", classify(percentage(85, 100), Threshold{85, 95}) == warn}, {"kernel filtering", storageError("Buffer I/O error") && !storageError("USB reset")}, {"invalid thresholds", !validThreshold(Threshold{95, 85}, 100)}}
	failed := 0
	for _, t := range tests {
		if t.ok {
			fmt.Println("PASS", t.name)
		} else {
			fmt.Println("FAIL", t.name)
			failed++
		}
	}
	if failed > 0 {
		return 1
	}
	return 0
}
func run() int {
	c := options()
	if c.SelfTest {
		return selfTest()
	}
	if c.Doctor {
		doctor()
		return 0
	}
	if !validThreshold(c.Capacity, 100) || !validThreshold(c.Inodes, 100) || !validThreshold(c.Descriptors, 100) || !validThreshold(c.Temperature, 200) || c.Timeout <= 0 || c.Watch < 0 || c.JSON && c.Metrics || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid options")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for {
		r := scan(ctx, c)
		if c.JSON {
			enc := json.NewEncoder(os.Stdout)
			if c.Watch == 0 {
				enc.SetIndent("", "  ")
			}
			if e := enc.Encode(r); e != nil {
				return 2
			}
		} else if c.Metrics {
			metrics(r)
		} else {
			terminal(r, c)
		}
		if ctx.Err() != nil {
			return 130
		}
		if c.Watch == 0 {
			switch r.Status {
			case critical:
				return 2
			case warn:
				return 1
			case unknown:
				return 3
			default:
				return 0
			}
		}
		timer := time.NewTimer(c.Watch)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 130
		case <-timer.C:
		}
	}
}
func main() { os.Exit(run()) }
