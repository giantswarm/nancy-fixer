package nancy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/pterm/pterm"

	"github.com/giantswarm/nancy-fixer/pkg/modules"
)

var ErrNancyParsingFailed = errors.New("failed to parse nancy output")

// ErrNancyFailed is returned when nancy exits non-zero and writes no report,
// which is how it ends a scan it could not run, for example on an HTTP error
// from the vulnerability API.
var ErrNancyFailed = errors.New("nancy failed without writing a report")

type VulnerablePackageJSON struct {
	Coordinates     string `json:"Coordinates"`
	Reference       string `json:"Reference"`
	Vulnerabilities []struct {
		ID          string `json:"ID"`
		Title       string `json:"Title"`
		Description string `json:"Description"`
		CvssScore   string `json:"CvssScore"`
		CvssVector  string `json:"CvssVector"`
		Cve         string `json:"Cve"`
		Reference   string `json:"Reference"`
		Excluded    bool   `json:"Excluded"`
	} `json:"Vulnerabilities"`
	InvalidSemVer bool `json:"InvalidSemVer"`
}

// ExcludedVulnerabilityJSON is a vulnerability of a scanned package that an
// exclusion matched, by its ID or its CVE.
type ExcludedVulnerabilityJSON struct {
	ID  string `json:"ID"`
	Cve string `json:"Cve"`
}

type NancySleuthOutputJSON struct {
	Audited []struct {
		Coordinates     string `json:"Coordinates"`
		Reference       string `json:"Reference"`
		Vulnerabilities any    `json:"Vulnerabilities"`
		InvalidSemVer   bool   `json:"InvalidSemVer"`
	} `json:"audited"`
	Excluded      []ExcludedVulnerabilityJSON `json:"excluded"`
	Exclusions    []string                    `json:"exclusions"`
	Invalid       []any                       `json:"invalid"`
	NumAudited    int                         `json:"num_audited"`
	NumExclusions int                         `json:"num_exclusions"`
	NumVulnerable int                         `json:"num_vulnerable"`
	Version       string                      `json:"version"`
	Vulnerable    []VulnerablePackageJSON     `json:"vulnerable"`
}

type Vulnerability struct {
	ID          string
	Title       string
	Description string
	CvssScore   string
}

func (v Vulnerability) String() string {
	return v.Title
}

type VulnerablePackage struct {
	Name            modules.PackageName
	Version         modules.SemanticVersion
	Vulnerabilities []Vulnerability
}

func (p VulnerablePackage) String() string {
	return fmt.Sprintf("%s@%s-[%d vulnerabilities]", p.Name, p.Version, len(p.Vulnerabilities))
}

func (p VulnerablePackage) ToPackage() modules.Package {
	return modules.Package{
		Name:    p.Name,
		Version: p.Version,
	}
}

func VulnerablePackagesContain(packages []VulnerablePackage, name modules.PackageName) bool {
	for _, pkg := range packages {
		if pkg.Name == name {
			return true
		}
	}
	return false
}

// ScanResult is the outcome of one nancy run.
type ScanResult struct {
	Vulnerable []VulnerablePackage
	// Matched holds the ID and the CVE of each vulnerability an exclusion
	// matched.
	Matched map[string]bool
	// Audited is the number of packages nancy scanned.
	Audited int
	// Complete reports whether every audited package has a valid report.
	Complete bool
}

func Scan(logger *pterm.Logger, dir string) (ScanResult, error) {
	logger.Debug("Running nancy sleuth...")
	nancyOutput, err := RunSleuth(logger, dir)
	if err != nil {
		return ScanResult{}, fmt.Errorf("run nancy sleuth: %w", err)
	}

	logger.Debug("Extracting vulnerable packages")
	vulnerablePackages, err := extractVulnerablePackages(nancyOutput)
	if err != nil {
		return ScanResult{}, fmt.Errorf("extract vulnerable packages: %w", err)
	}

	matched := map[string]bool{}
	for _, v := range nancyOutput.Excluded {
		for _, id := range []string{v.ID, v.Cve} {
			if id != "" {
				matched[id] = true
			}
		}
	}

	return ScanResult{
		Vulnerable: vulnerablePackages,
		Matched:    matched,
		Audited:    nancyOutput.NumAudited,
		Complete:   nancyOutput.NumAudited == len(nancyOutput.Audited) && len(nancyOutput.Invalid) == 0,
	}, nil
}

func RunSleuth(logger *pterm.Logger, dir string) (NancySleuthOutputJSON, error) {
	nancyExecutable, err := exec.LookPath("nancy")
	if err != nil {
		return NancySleuthOutputJSON{}, fmt.Errorf("find nancy executable: %w", err)
	}
	goExecutable, err := exec.LookPath("go")
	if err != nil {
		return NancySleuthOutputJSON{}, fmt.Errorf("find go executable: %w", err)
	}

	var goStdErr bytes.Buffer

	r, w := io.Pipe()
	goCmd := exec.Cmd{
		Path:   goExecutable,
		Args:   []string{goExecutable, "list", "-json", "-deps", "./..."},
		Dir:    dir,
		Stdout: w,
		Stderr: &goStdErr,
		// Override GOTOOLCHAIN so Go can switch to the version required by the
		// target repo's go.mod, even when the parent process has GOTOOLCHAIN=local.
		Env: append(os.Environ(), "GOTOOLCHAIN=auto"),
	}

	var out bytes.Buffer
	var nancyStdErr bytes.Buffer

	nancyCmd := exec.Cmd{
		Path: nancyExecutable,
		Args: []string{
			nancyExecutable,
			"sleuth",
			"--skip-update-check",
			"--quiet",
			"--no-color",
			"--exclude-vulnerability-file=./.nancy-ignore",
			"--additional-exclude-vulnerability-files=./.nancy-ignore.generated",
			"--output=json-pretty",
		},
		Dir:    dir,
		Stdin:  r,
		Stdout: &out,
		Stderr: &nancyStdErr,
	}

	logger.Debug("Running go", logger.Args("args", goCmd.Args))
	err = goCmd.Start()
	if err != nil {
		return NancySleuthOutputJSON{}, fmt.Errorf("start go list command: %w", err)
	}

	logger.Debug("Running nancy", logger.Args("args", nancyCmd.Args))
	err = nancyCmd.Start()
	if err != nil {
		logger.Debug("Failed to start nancy command", logger.Args("error", err, "stderr", nancyStdErr.String()))
		return NancySleuthOutputJSON{}, fmt.Errorf("start nancy command: %w", err)
	}
	err = goCmd.Wait()
	if err != nil {
		logger.Debug("Failed waiting for go command", logger.Args("error", err, "stderr", goStdErr.String()))
		return NancySleuthOutputJSON{}, fmt.Errorf("wait for go list command: %w", err)
	}

	if err := w.Close(); err != nil {
		logger.Debug("Failed closing PipeWriter", logger.Args("error", err))
		return NancySleuthOutputJSON{}, fmt.Errorf("close go list pipe: %w", err)
	}

	err = nancyCmd.Wait()
	if err != nil {
		logger.Debug("Failed waiting for nancy command", logger.Args("error", err, "stderr", nancyStdErr.String()))
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return NancySleuthOutputJSON{}, fmt.Errorf("wait for nancy command: %w", err)
		}
		// nancy also exits non-zero when it finds a vulnerability, and then
		// its report is on stdout.
		if len(bytes.TrimSpace(out.Bytes())) == 0 {
			return NancySleuthOutputJSON{}, fmt.Errorf("%w: exit code %d: %s", ErrNancyFailed, exitErr.ExitCode(), strings.TrimSpace(nancyStdErr.String()))
		}
	}

	logger.Debug("Parsing nancy output")
	nancyOutput, err := parseNancyOutput(out)
	if err != nil {
		// Print nancy stderr here which might contain useful informations to understand which the command failed, e.g 401 errors to OSS index.
		logger.Error("Failed parsing nancy output", logger.Args("error", err))
		// If the output is not valid JSON, we cannot proceed.
		// Display nancy's stderr to help diagnose the issue.
		if nancyStdErr.Len() > 0 {
			logger.Error("Nancy stderr:", logger.Args("stderr", nancyStdErr.String()))
		}
		return NancySleuthOutputJSON{}, ErrNancyParsingFailed
	}

	return nancyOutput, nil
}

func parseNancyOutput(output bytes.Buffer) (NancySleuthOutputJSON, error) {
	jsonParsed := NancySleuthOutputJSON{}

	err := json.Unmarshal(output.Bytes(), &jsonParsed)
	if err != nil {
		return NancySleuthOutputJSON{}, fmt.Errorf("parse nancy output: %w", err)
	}
	return jsonParsed, nil
}

func extractVulnerablePackages(outputJSON NancySleuthOutputJSON) ([]VulnerablePackage, error) {
	vulnerablePackages := []VulnerablePackage{}

	for _, vulnerablePackageJSON := range outputJSON.Vulnerable {
		vulnerabilities := []Vulnerability{}

		for _, vulnerabilityJSON := range vulnerablePackageJSON.Vulnerabilities {
			vulnerability := Vulnerability{
				ID:          vulnerabilityJSON.ID,
				Title:       vulnerabilityJSON.Title,
				Description: vulnerabilityJSON.Description,
				CvssScore:   vulnerabilityJSON.CvssScore,
			}
			vulnerabilities = append(vulnerabilities, vulnerability)
		}

		name, version := UnpackCoordinates(vulnerablePackageJSON.Coordinates)
		semVer, err := modules.BuildSemVer(version)
		if err != nil {
			return nil, fmt.Errorf("parse vulnerable package version: %w", err)
		}

		vulnerablePackage := VulnerablePackage{
			Name:            modules.PackageName(name),
			Version:         semVer,
			Vulnerabilities: vulnerabilities,
		}
		vulnerablePackages = append(vulnerablePackages, vulnerablePackage)

	}
	return vulnerablePackages, nil

}

// coordinates example: pkg:golang/github.com/hashicorp/consul/api@v1.20.0
// name example: github.com/hashicorp/consul/api
// version example: v1.20.0
func UnpackCoordinates(coordinates string) (name string, version string) {
	coordinatesParts := strings.Split(coordinates, "@")
	name = strings.TrimPrefix(coordinatesParts[0], "pkg:golang/")
	version = coordinatesParts[1]
	return name, version

}
