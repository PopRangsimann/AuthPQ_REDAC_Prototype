package orchestrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/ethclient"
)

// EnvInfo is the environment log of a sweep (plan §5): what ran, on what, from which code.
// Every run of a sweep shares it.
type EnvInfo struct {
	Started    time.Time         `json:"started"`
	GOOS       string            `json:"goos"`
	GOARCH     string            `json:"goarch"`
	NumCPU     int               `json:"num_cpu"`
	GoVersion  string            `json:"go_version"`
	Host       map[string]string `json:"host"`        // CPU model, memory, kernel
	Docker     string            `json:"docker"`      // server version, if Docker is used
	Besu       []string          `json:"besu"`        // web3_clientVersion of each validator
	GitCommit  string            `json:"git_commit"`  // HEAD of the code that ran
	GitDirty   bool              `json:"git_dirty"`   // uncommitted changes when it ran
	GitChanged []string          `json:"git_changed"` // which files, if dirty
	Files      map[string]string `json:"files_sha256"`
}

// CollectEnv records the environment. files are hashed (experiment, parameters, topology);
// rpcs are the validators' endpoints. A value that cannot be read is recorded as the error,
// never left out silently.
func CollectEnv(ctx context.Context, root string, files []string, rpcs []string) EnvInfo {
	e := EnvInfo{Started: time.Now().UTC(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		NumCPU: runtime.NumCPU(), GoVersion: runtime.Version(), Host: map[string]string{},
		Files: map[string]string{}}
	run := func(name string, args ...string) string {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			return "error: " + err.Error()
		}
		return strings.TrimSpace(string(out))
	}
	e.Host["uname"] = run("uname", "-a")
	switch runtime.GOOS {
	case "darwin":
		e.Host["cpu"] = run("sysctl", "-n", "machdep.cpu.brand_string")
		e.Host["memory_bytes"] = run("sysctl", "-n", "hw.memsize")
		e.Host["power"] = run("pmset", "-g", "batt") // battery or AC: a laptop may throttle on battery
	case "linux":
		e.Host["cpu"] = firstLine("/proc/cpuinfo", "model name")
		e.Host["memory"] = firstLine("/proc/meminfo", "MemTotal")
		e.Host["instance_type"] = run("cat", "/sys/devices/virtual/dmi/id/product_name")
	}
	e.Docker = run("docker", "version", "--format", "{{.Server.Version}}")
	e.GitCommit = run("git", "rev-parse", "HEAD")
	if st := run("git", "status", "--porcelain"); st != "" {
		e.GitDirty = true
		e.GitChanged = strings.Split(st, "\n")
	}
	for _, f := range files {
		if b, err := os.ReadFile(f); err != nil {
			e.Files[f] = "error: " + err.Error()
		} else {
			h := sha256.Sum256(b)
			e.Files[f] = hex.EncodeToString(h[:])
		}
	}
	for _, url := range rpcs {
		e.Besu = append(e.Besu, clientVersion(ctx, url))
	}
	return e
}

func clientVersion(ctx context.Context, url string) string {
	c, err := ethclient.DialContext(ctx, url)
	if err != nil {
		return url + ": error: " + err.Error()
	}
	defer c.Close()
	var v string
	if err := c.Client().CallContext(ctx, &v, "web3_clientVersion"); err != nil {
		return url + ": error: " + err.Error()
	}
	return url + ": " + v
}

func firstLine(path, prefix string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "error: " + err.Error()
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		if strings.HasPrefix(l, prefix) {
			return strings.TrimSpace(l)
		}
	}
	return "error: no " + prefix
}
