package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseStatsResponse(t *testing.T) {
	response := "POOLS: 2\n" +
		"STATE: VALID PRIMARY\n" +
		"THREADS: live 10 idle 8\n" +
		"QUEUE: 3 items\n" +
		"MEMSTATS: heap 100.50M mmap 200.00M used 80.25M free 20.25M\n"
	parsed := parseStatsResponse(response)
	if parsed["pools"] != 2 {
		t.Errorf("pools = %v, want 2", parsed["pools"])
	}
	if parsed["state"] != 1 {
		t.Errorf("state = %v, want 1", parsed["state"])
	}
	if parsed["threads_live"] != 10 {
		t.Errorf("threads_live = %v, want 10", parsed["threads_live"])
	}
	if parsed["threads_idle"] != 8 {
		t.Errorf("threads_idle = %v, want 8", parsed["threads_idle"])
	}
	if parsed["queue_items"] != 3 {
		t.Errorf("queue_items = %v, want 3", parsed["queue_items"])
	}
	if parsed["memory_heap_mb"] != 100.50 {
		t.Errorf("memory_heap_mb = %v, want 100.50", parsed["memory_heap_mb"])
	}
	if parsed["memory_used_mb"] != 80.25 {
		t.Errorf("memory_used_mb = %v, want 80.25", parsed["memory_used_mb"])
	}
}

func TestParseStatsResponseInvalidState(t *testing.T) {
	parsed := parseStatsResponse("STATE: INVALID SECONDARY\n")
	if parsed["state"] != 0 {
		t.Errorf("state = %v, want 0", parsed["state"])
	}
}

func TestParseStatsResponseEmpty(t *testing.T) {
	if parsed := parseStatsResponse(""); len(parsed) != 0 {
		t.Errorf("expected empty map, got %v", parsed)
	}
}

func TestParseVersionResponse(t *testing.T) {
	version, sig, ok := parseVersionResponse("ClamAV 1.0.0/26853/Thu Mar 16 08:15:13 2023\n")
	if !ok {
		t.Fatal("expected ok=true")
	}
	if version != "1.0.0" {
		t.Errorf("version = %q, want 1.0.0", version)
	}
	if sig != 26853 {
		t.Errorf("sig = %d, want 26853", sig)
	}
}

func TestParseVersionResponseInvalid(t *testing.T) {
	if _, _, ok := parseVersionResponse("no version here"); ok {
		t.Error("expected ok=false")
	}
}

func TestParseLogContents(t *testing.T) {
	lines := []string{
		"Thu Mar 16 08:15:13 2023 -> /tmp/eicar.txt: Eicar-Test-Signature FOUND",
		"Thu Mar 16 08:15:14 2023 -> /tmp/clean.txt: OK",
		"Thu Mar 16 08:15:15 2023 -> stream: OK",
		"# comment: Win.Virus FOUND should be ignored",
		"Scanned files: 10",
	}
	viruses, files := parseLogContents(lines)
	if viruses != 1 {
		t.Errorf("viruses = %d, want 1", viruses)
	}
	if files != 10 {
		t.Errorf("files = %d, want 10 (summary override)", files)
	}
}

func TestFreshclamUpdated(t *testing.T) {
	if !freshclamUpdated([]string{"Thu Mar 16 Database updated (12345 signatures)"}) {
		t.Error("expected updated=true")
	}
	if !freshclamUpdated([]string{"bytecode database available"}) {
		t.Error("expected updated=true for bytecode line")
	}
	if freshclamUpdated([]string{"downloading database..."}) {
		t.Error("expected updated=false")
	}
}

func TestFormatPrometheusGolden(t *testing.T) {
	state, pools, live, idle, queue := 1, 2, 10, 8, 3
	heap, used := 100.5, 80.25
	sig, viruses, files, db := 26853, 4, 120, 1
	s := Stats{
		HasData:           true,
		State:             &state,
		Pools:             &pools,
		ThreadsLive:       &live,
		ThreadsIdle:       &idle,
		QueueItems:        &queue,
		MemoryHeapMB:      &heap,
		MemoryUsedMB:      &used,
		SignatureVersion:  &sig,
		Version:           "1.0.0",
		VirusesFoundTotal: &viruses,
		FilesScannedTotal: &files,
		DatabaseUpdated:   &db,
	}
	const want = `# HELP clamav_up ClamAV daemon is up and responding
# TYPE clamav_up gauge
clamav_up 1
# HELP clamav_state ClamAV daemon state (1=valid, 0=invalid)
# TYPE clamav_state gauge
clamav_state 1
# HELP clamav_pools_total Total number of pools
# TYPE clamav_pools_total gauge
clamav_pools_total 2
# HELP clamav_threads_live Number of live threads
# TYPE clamav_threads_live gauge
clamav_threads_live 10
# HELP clamav_threads_idle Number of idle threads
# TYPE clamav_threads_idle gauge
clamav_threads_idle 8
# HELP clamav_queue_items Number of items in queue
# TYPE clamav_queue_items gauge
clamav_queue_items 3
# HELP clamav_memory_heap_mb Heap memory in MB
# TYPE clamav_memory_heap_mb gauge
clamav_memory_heap_mb 100.5
# HELP clamav_memory_used_mb Used memory in MB
# TYPE clamav_memory_used_mb gauge
clamav_memory_used_mb 80.25
# HELP clamav_signature_version Current virus signature database version
# TYPE clamav_signature_version gauge
clamav_signature_version 26853
# HELP clamav_version ClamAV version info
# TYPE clamav_version gauge
clamav_version{version="1.0.0"} 1
# HELP clamav_viruses_found_total Total number of viruses found
# TYPE clamav_viruses_found_total counter
clamav_viruses_found_total 4
# HELP clamav_files_scanned_total Total number of files scanned
# TYPE clamav_files_scanned_total counter
clamav_files_scanned_total 120
# HELP clamav_database_updated Database update status (1=updated, 0=not updated)
# TYPE clamav_database_updated gauge
clamav_database_updated 1
`
	if got := formatPrometheus(s); got != want {
		t.Errorf("exposition mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestFormatPrometheusDown(t *testing.T) {
	out := formatPrometheus(Stats{})
	if !strings.Contains(out, "clamav_up 0") {
		t.Errorf("expected clamav_up 0, got:\n%s", out)
	}
}

// startStubClamd serves canned STATS/VERSION replies over TCP, like clamd
// does for `z`-prefixed commands (reply, then close).
func startStubClamd(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				switch string(buf[:n]) {
				case "zSTATS\x00":
					_, _ = c.Write([]byte("POOLS: 1\n\nSTATE: VALID PRIMARY\n" +
						"THREADS: live 1  idle 0 max 10 idle-timeout 30\nQUEUE: 0 items\n" +
						"MEMSTATS: heap 3.5M mmap 0.1M used 2.9M free 0.6M releasable 0.1M\nEND\x00"))
				case "zVERSION\x00":
					_, _ = c.Write([]byte("ClamAV 1.4.1/27470/Sat Nov 28 09:00:00 2026\x00"))
				}
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func newTestExporter(host string, port int) *Exporter {
	return &Exporter{
		cfg:    Config{TCPHost: host, TCPPort: port},
		useTCP: true,
	}
}

func withLogPaths(t *testing.T, clamd, freshclam []string) {
	t.Helper()
	oldClamd, oldFresh := clamdLogPaths, freshclamLogPaths
	clamdLogPaths, freshclamLogPaths = clamd, freshclam
	t.Cleanup(func() { clamdLogPaths, freshclamLogPaths = oldClamd, oldFresh })
}

func TestCollectAgainstStubClamd(t *testing.T) {
	dir := t.TempDir()
	clamdLog := filepath.Join(dir, "clamd.log")
	freshLog := filepath.Join(dir, "freshclam.log")
	if err := os.WriteFile(clamdLog, []byte(
		"-> /tmp/eicar.txt: Eicar-Test-Signature FOUND\n-> stream: OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(freshLog, []byte("daily.cld database is up-to-date\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withLogPaths(t, []string{clamdLog}, []string{freshLog})

	out := formatPrometheus(newTestExporter(startStubClamd(t)).collect())
	for _, want := range []string{
		"clamav_up 1",
		"clamav_state 1",
		"clamav_pools_total 1",
		"clamav_threads_live 1",
		"clamav_threads_idle 0",
		"clamav_queue_items 0",
		"clamav_memory_heap_mb 3.5",
		"clamav_memory_used_mb 2.9",
		"clamav_signature_version 27470",
		`clamav_version{version="1.4.1"} 1`,
		"clamav_viruses_found_total 1",
		// Only ": OK" / ": FOUND" lines count as scanned (inherited behaviour),
		// so the "<sig> FOUND" line is not counted here.
		"clamav_files_scanned_total 1",
		"clamav_database_updated 1",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
}

func TestCollectClamdDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // nothing listening now
	withLogPaths(t, nil, nil)

	out := formatPrometheus(newTestExporter("127.0.0.1", port).collect())
	if !strings.Contains(out, "clamav_up 0\n") {
		t.Errorf("expected clamav_up 0, got:\n%s", out)
	}
	if strings.Contains(out, "clamav_state") || strings.Contains(out, "clamav_version") {
		t.Errorf("unexpected daemon metrics when clamd is down:\n%s", out)
	}
}

func TestHandlersMethods(t *testing.T) {
	withLogPaths(t, nil, nil)
	e := newTestExporter(startStubClamd(t))
	cases := []struct {
		handler http.HandlerFunc
		method  string
		want    int
	}{
		{metricsHandler(e), http.MethodGet, http.StatusOK},
		{metricsHandler(e), http.MethodHead, http.StatusOK},
		{metricsHandler(e), http.MethodPost, http.StatusMethodNotAllowed},
		{healthHandler, http.MethodGet, http.StatusOK},
		{healthHandler, http.MethodDelete, http.StatusMethodNotAllowed},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		c.handler(rec, httptest.NewRequest(c.method, "/", nil))
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d", c.method, rec.Code, c.want)
		}
	}
}
