// Command clamav-exporter exposes ClamAV statistics and database information
// to Prometheus.
//
// It replaced the original Python exporter (see issue
// OpenGovMail/OpenGovMail#291) and keeps its metrics and endpoints:
//
//   - Unix socket probing with TCP fallback (clamav:3310)
//   - `z<COMMAND>\0` wire protocol with 5s timeout
//   - GET /metrics as text/plain; version=0.0.4 (13 metrics)
//   - GET /health returning OK
//   - Log parsing of clamd.log and freshclam.log
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	clamavSocketPaths = []string{
		"/var/run/clamav/clamd.ctl",
		"/var/run/clamav/clamd.sock",
		"/var/run/clamav/clamd.socket",
		"/tmp/clamd.socket",
	}
	clamdLogPaths = []string{
		"/var/log/clamav/clamd.log",
		"/var/log/clamd.log",
	}
	freshclamLogPaths = []string{
		"/var/log/clamav/freshclam.log",
		"/var/log/freshclam.log",
	}

	rePools       = regexp.MustCompile(`(\d+)`)
	reThreadsLive = regexp.MustCompile(`live (\d+)`)
	reThreadsIdle = regexp.MustCompile(`idle (\d+)`)
	reQueueItems  = regexp.MustCompile(`(\d+) items`)
	reMemstats    = regexp.MustCompile(`heap ([\d.]+)M mmap ([\d.]+)M used ([\d.]+)M free ([\d.]+)M`)
	reVersion     = regexp.MustCompile(`ClamAV ([0-9.]+)/(\d+)`)
	reScanned     = regexp.MustCompile(`Scanned files: (\d+)`)
)

// Config holds runtime configuration, all overridable via environment.
type Config struct {
	TCPPort      int
	ExporterPort string
	StartupDelay time.Duration
	TCPHost      string
	SocketPaths  []string
}

// Stats mirrors the metrics collected by the Python implementation.
type Stats struct {
	HasData           bool
	State             *int
	Pools             *int
	ThreadsLive       *int
	ThreadsIdle       *int
	QueueItems        *int
	MemoryHeapMB      *float64
	MemoryUsedMB      *float64
	SignatureVersion  *int
	Version           string
	VirusesFoundTotal *int
	FilesScannedTotal *int
	DatabaseUpdated   *int
}

// Exporter queries ClamAV and formats Prometheus exposition output.
type Exporter struct {
	cfg        Config
	socketPath string
	useTCP     bool
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadConfig() Config {
	tcpPort := 3310
	if v := os.Getenv("CLAMAV_TCP_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			tcpPort = n
		}
	}
	delaySecs := 10
	if v := os.Getenv("STARTUP_DELAY_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			delaySecs = n
		}
	}
	return Config{
		TCPHost:      getEnv("CLAMAV_TCP_HOST", "clamav"),
		TCPPort:      tcpPort,
		ExporterPort: getEnv("EXPORTER_PORT", "9810"),
		StartupDelay: time.Duration(delaySecs) * time.Second,
		SocketPaths:  clamavSocketPaths,
	}
}

// sanitizeForLog removes newline characters to prevent log injection.
func sanitizeForLog(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

// findSocket probes Unix socket paths, falling back to TCP like the Python version.
func (e *Exporter) findSocket() {
	for _, dir := range []string{"/var/run/clamav", "/var/run", "/tmp"} {
		if entries, err := os.ReadDir(dir); err == nil {
			names := make([]string, 0, len(entries))
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			log.Printf("Files in %s: %v", dir, names)
		}
	}
	for _, p := range e.cfg.SocketPaths {
		if _, err := os.Stat(p); err == nil {
			e.socketPath = p
			e.useTCP = false
			log.Printf("Found ClamAV Unix socket at: %s", p)
			return
		}
	}
	log.Printf("No Unix socket found. Attempting TCP %s:%d", e.cfg.TCPHost, e.cfg.TCPPort)
	e.useTCP = true
}

// connectAndSend sends a null-terminated `z<command>` request and reads the reply.
func (e *Exporter) connectAndSend(command string) string {
	dial := func() (net.Conn, error) {
		if e.useTCP {
			return net.DialTimeout("tcp", net.JoinHostPort(e.cfg.TCPHost, strconv.Itoa(e.cfg.TCPPort)), 5*time.Second)
		}
		if e.socketPath == "" {
			e.findSocket()
			if e.socketPath == "" && !e.useTCP {
				return nil, fmt.Errorf("no ClamAV connection available")
			}
		}
		if e.useTCP {
			return net.DialTimeout("tcp", net.JoinHostPort(e.cfg.TCPHost, strconv.Itoa(e.cfg.TCPPort)), 5*time.Second)
		}
		return net.DialTimeout("unix", e.socketPath, 5*time.Second)
	}

	conn, err := dial()
	if err != nil {
		log.Printf("Error connecting to ClamAV: %s", sanitizeForLog(err.Error()))
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte("z" + command + "\x00")); err != nil {
		log.Printf("Error sending command to ClamAV: %s", sanitizeForLog(err.Error()))
		return ""
	}
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			sb.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return sb.String()
}

// parseStatsResponse parses the output of the ClamAV STATS command.
func parseStatsResponse(response string) map[string]any {
	stats := map[string]any{}
	for _, line := range strings.Split(response, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "POOLS":
			if m := rePools.FindStringSubmatch(value); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					stats["pools"] = n
				}
			}
		case "STATE":
			if strings.Contains(value, "VALID PRIMARY") {
				stats["state"] = 1
			} else {
				stats["state"] = 0
			}
		case "THREADS":
			if m := reThreadsLive.FindStringSubmatch(value); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					stats["threads_live"] = n
				}
			}
			if m := reThreadsIdle.FindStringSubmatch(value); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					stats["threads_idle"] = n
				}
			}
		case "QUEUE":
			if m := reQueueItems.FindStringSubmatch(value); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					stats["queue_items"] = n
				}
			}
		case "MEMSTATS":
			if m := reMemstats.FindStringSubmatch(value); m != nil {
				if f, err := strconv.ParseFloat(m[1], 64); err == nil {
					stats["memory_heap_mb"] = f
				}
				if f, err := strconv.ParseFloat(m[3], 64); err == nil {
					stats["memory_used_mb"] = f
				}
			}
		}
	}
	return stats
}

// parseVersionResponse parses the output of the ClamAV VERSION command.
func parseVersionResponse(response string) (version string, sig int, ok bool) {
	m := reVersion.FindStringSubmatch(response)
	if m == nil {
		return "", 0, false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, false
	}
	return m[1], n, true
}

// parseLogContents tallies virus and scan counts from clamd log text.
func parseLogContents(lines []string) (viruses, files int) {
	for _, line := range lines {
		if strings.Contains(line, "FOUND") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			viruses++
		}
		if strings.Contains(line, ": OK") || strings.Contains(line, ": FOUND") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "#") && (strings.Contains(line, "/") || strings.Contains(line, "stream:")) {
				files++
			}
		}
		if m := reScanned.FindStringSubmatch(line); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && n > files {
				files = n
			}
		}
	}
	return viruses, files
}

// freshclamUpdated reports whether freshclam log text shows an updated database.
func freshclamUpdated(lines []string) bool {
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		if strings.Contains(line, "Database updated") ||
			strings.Contains(line, "is up-to-date") ||
			strings.Contains(line, "bytecode database available") {
			return true
		}
	}
	return false
}

func readLogFile(paths []string) []string {
	for _, p := range paths {
		data, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			// A file that exists but cannot be read (e.g. permissions when running
			// as non-root) would otherwise silently report zeros.
			if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("Warning: cannot read log file %s: %s", p, sanitizeForLog(err.Error()))
			}
			continue
		}
		return strings.Split(string(data), "\n")
	}
	return nil
}

// collect gathers STATS, VERSION and log-derived metrics.
func (e *Exporter) collect() Stats {
	var s Stats
	parsed := parseStatsResponse(e.connectAndSend("STATS"))
	if len(parsed) > 0 {
		s.HasData = true
	}
	if v, ok := parsed["state"].(int); ok {
		s.State = &v
	}
	if v, ok := parsed["pools"].(int); ok {
		s.Pools = &v
	}
	if v, ok := parsed["threads_live"].(int); ok {
		s.ThreadsLive = &v
	}
	if v, ok := parsed["threads_idle"].(int); ok {
		s.ThreadsIdle = &v
	}
	if v, ok := parsed["queue_items"].(int); ok {
		s.QueueItems = &v
	}
	if v, ok := parsed["memory_heap_mb"].(float64); ok {
		s.MemoryHeapMB = &v
	}
	if v, ok := parsed["memory_used_mb"].(float64); ok {
		s.MemoryUsedMB = &v
	}
	if version, sig, ok := parseVersionResponse(e.connectAndSend("VERSION")); ok {
		s.Version = version
		s.SignatureVersion = &sig
	}
	viruses, files := parseLogContents(readLogFile(clamdLogPaths))
	s.VirusesFoundTotal = &viruses
	s.FilesScannedTotal = &files
	db := 0
	if freshclamUpdated(readLogFile(freshclamLogPaths)) {
		db = 1
	}
	s.DatabaseUpdated = &db
	if len(parsed) == 0 && s.Version == "" {
		log.Print("No STATS/VERSION response from ClamAV")
	}
	return s
}

// formatPrometheus renders Stats in Prometheus exposition format.
func formatPrometheus(s Stats) string {
	var sb strings.Builder
	up := 0
	if s.HasData {
		up = 1
	}
	fmt.Fprintf(&sb, "# HELP clamav_up ClamAV daemon is up and responding\n# TYPE clamav_up gauge\nclamav_up %d\n", up)
	if s.State != nil {
		fmt.Fprintf(&sb, "# HELP clamav_state ClamAV daemon state (1=valid, 0=invalid)\n# TYPE clamav_state gauge\nclamav_state %d\n", *s.State)
	}
	if s.Pools != nil {
		fmt.Fprintf(&sb, "# HELP clamav_pools_total Total number of pools\n# TYPE clamav_pools_total gauge\nclamav_pools_total %d\n", *s.Pools)
	}
	if s.ThreadsLive != nil {
		fmt.Fprintf(&sb, "# HELP clamav_threads_live Number of live threads\n# TYPE clamav_threads_live gauge\nclamav_threads_live %d\n", *s.ThreadsLive)
	}
	if s.ThreadsIdle != nil {
		fmt.Fprintf(&sb, "# HELP clamav_threads_idle Number of idle threads\n# TYPE clamav_threads_idle gauge\nclamav_threads_idle %d\n", *s.ThreadsIdle)
	}
	if s.QueueItems != nil {
		fmt.Fprintf(&sb, "# HELP clamav_queue_items Number of items in queue\n# TYPE clamav_queue_items gauge\nclamav_queue_items %d\n", *s.QueueItems)
	}
	if s.MemoryHeapMB != nil {
		fmt.Fprintf(&sb, "# HELP clamav_memory_heap_mb Heap memory in MB\n# TYPE clamav_memory_heap_mb gauge\nclamav_memory_heap_mb %v\n", *s.MemoryHeapMB)
	}
	if s.MemoryUsedMB != nil {
		fmt.Fprintf(&sb, "# HELP clamav_memory_used_mb Used memory in MB\n# TYPE clamav_memory_used_mb gauge\nclamav_memory_used_mb %v\n", *s.MemoryUsedMB)
	}
	if s.SignatureVersion != nil {
		fmt.Fprintf(&sb, "# HELP clamav_signature_version Current virus signature database version\n# TYPE clamav_signature_version gauge\nclamav_signature_version %d\n", *s.SignatureVersion)
	}
	if s.Version != "" {
		fmt.Fprintf(&sb, "# HELP clamav_version ClamAV version info\n# TYPE clamav_version gauge\nclamav_version{version=\"%s\"} 1\n", s.Version)
	}
	if s.VirusesFoundTotal != nil {
		fmt.Fprintf(&sb, "# HELP clamav_viruses_found_total Total number of viruses found\n# TYPE clamav_viruses_found_total counter\nclamav_viruses_found_total %d\n", *s.VirusesFoundTotal)
	}
	if s.FilesScannedTotal != nil {
		fmt.Fprintf(&sb, "# HELP clamav_files_scanned_total Total number of files scanned\n# TYPE clamav_files_scanned_total counter\nclamav_files_scanned_total %d\n", *s.FilesScannedTotal)
	}
	if s.DatabaseUpdated != nil {
		fmt.Fprintf(&sb, "# HELP clamav_database_updated Database update status (1=updated, 0=not updated)\n# TYPE clamav_database_updated gauge\nclamav_database_updated %d\n", *s.DatabaseUpdated)
	}
	return sb.String()
}

func metricsHandler(e *Exporter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowGet(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		if _, err := fmt.Fprint(w, formatPrometheus(e.collect())); err != nil {
			log.Printf("Error writing metrics response: %s", sanitizeForLog(err.Error()))
		}
	}
}

// allowGet rejects anything other than GET/HEAD with 405.
func allowGet(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	if !allowGet(w, r) {
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprint(w, "OK")
}

func main() {
	cfg := loadConfig()
	exporter := &Exporter{cfg: cfg}

	// Probe for the socket only after the delay, so a clamd that is still
	// starting does not leave the exporter stuck on the TCP fallback.
	if cfg.StartupDelay > 0 {
		log.Print("Waiting for ClamAV to be ready...")
		time.Sleep(cfg.StartupDelay)
	}
	exporter.findSocket()

	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", metricsHandler(exporter))
	mux.HandleFunc("/health", healthHandler)

	addr := "0.0.0.0:" + cfg.ExporterPort
	log.Printf("Starting ClamAV exporter on port %s", cfg.ExporterPort)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("Exporter exited: %s", sanitizeForLog(err.Error()))
	}
}
