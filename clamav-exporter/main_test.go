package main

import (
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
	out := formatPrometheus(s)
	for _, want := range []string{
		"clamav_up 1",
		"clamav_state 1",
		"clamav_pools_total 2",
		"clamav_threads_live 10",
		"clamav_threads_idle 8",
		"clamav_queue_items 3",
		"clamav_memory_heap_mb 100.5",
		"clamav_memory_used_mb 80.25",
		"clamav_signature_version 26853",
		`clamav_version{version="1.0.0"} 1`,
		"clamav_viruses_found_total 4",
		"clamav_files_scanned_total 120",
		"clamav_database_updated 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
}

func TestFormatPrometheusDown(t *testing.T) {
	out := formatPrometheus(Stats{})
	if !strings.Contains(out, "clamav_up 0") {
		t.Errorf("expected clamav_up 0, got:\n%s", out)
	}
}
