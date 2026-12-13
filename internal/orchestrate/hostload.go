package orchestrate

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// HostLoad is what else kept the host busy at the end of a run's measurement (host.json). Two
// pilot runs ran 2–3× slower than their neighbours with no check failing (plan §9.1, findings
// 35 and 37); this record shows whether other programs were using the CPU then. The run's own
// programs (and Docker's VM, which runs the validators) appear in it too, under their names.
type HostLoad struct {
	At      time.Time   `json:"at"`
	LoadAvg string      `json:"loadavg"` // 1, 5 and 15 minute load averages, as the OS reports them
	Top     []ProcShare `json:"top"`     // processes by CPU share, largest first
}

// ProcShare is one process's CPU share as ps reports it (macOS: a decaying average over about
// the last minute; Linux: over the process's lifetime), in percent of one core.
type ProcShare struct {
	Command string  `json:"command"`
	CPU     float64 `json:"cpu_pct"`
}

// hostTop is how many processes HostLoad lists. Source: enough to show the run's own heaviest
// programs (Docker's VM, the members) and still the largest outside ones on an 8-core host.
const hostTop = 15

// Fields of the OS reports read here. Source: proc(5) (/proc/loadavg starts with the 1, 5 and
// 15 minute averages) and the "pcpu=,comm=" format asked of ps (share, then command).
const (
	loadAvgFields = 3
	psFields      = 2
	floatBits     = 64 // strconv.ParseFloat bit size of a float64
)

// SampleHost reads the load average and the busiest processes now.
func SampleHost() HostLoad {
	h := HostLoad{At: time.Now().UTC()}
	switch runtime.GOOS {
	case "darwin":
		if out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output(); err == nil {
			h.LoadAvg = strings.Trim(strings.TrimSpace(string(out)), "{} ")
		}
	case "linux":
		if b, err := os.ReadFile("/proc/loadavg"); err == nil {
			h.LoadAvg = strings.Join(strings.Fields(string(b))[:loadAvgFields], " ")
		}
	}
	out, err := exec.Command("ps", "-Ao", "pcpu=,comm=").Output()
	if err != nil {
		return h
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < psFields {
			continue
		}
		v, err := strconv.ParseFloat(f[0], floatBits)
		if err != nil {
			continue
		}
		h.Top = append(h.Top, ProcShare{Command: filepath.Base(strings.Join(f[1:], " ")), CPU: v})
	}
	sort.Slice(h.Top, func(i, j int) bool { return h.Top[i].CPU > h.Top[j].CPU })
	h.Top = h.Top[:min(len(h.Top), hostTop)]
	return h
}

func writeHost(path string, h HostLoad) error {
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, filePerm)
}
