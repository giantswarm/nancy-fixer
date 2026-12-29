package fix

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pterm/pterm"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/nancy-fixer/internal/gomodtest"
	"github.com/giantswarm/nancy-fixer/pkg/gocli"
	"github.com/giantswarm/nancy-fixer/pkg/modules"
	"github.com/giantswarm/nancy-fixer/pkg/modules/revisions"
	"github.com/giantswarm/nancy-fixer/pkg/nancy"
)

const (
	pseudoVersion  = "v0.0.0-20260101000000-abcdefabcdef"
	vulnOld        = "v1.0.0"
	vulnNew        = "v1.1.0"
	vulnModule     = "example.com/vuln"
	cve            = "CVE-2024-12886"
	vulnSourceFile = "vuln.go"
)

// TestFixVulnerablePackage runs the fix against modules served from a local
// proxy; only the nancy scan is faked. The parent example.com/fork stands for
// a fork pinned at a pseudo-version, which has no tagged version to update to.
// It is either required directly or, as in a real fork, through a replace of
// the upstream module example.com/upstream.
func TestFixVulnerablePackage(t *testing.T) {
	testCases := []struct {
		name string
		// vulnVersion is the version of example.com/vuln the app requires.
		vulnVersion string
		// newerVuln is a newer tagged version of example.com/vuln, if any.
		newerVuln string
		// replaced requires the fork through a replace of example.com/upstream.
		replaced bool
		// vulnerable are the versions of example.com/vuln the fake scan reports.
		vulnerable     []string
		expectedResult FixResult
		expectedVuln   string
		expectedIgnore bool
	}{
		{
			name:        "parent without tagged version: the bump fixes the finding",
			vulnVersion: vulnOld,
			newerVuln:   vulnNew,
			vulnerable:  []string{vulnOld},
			expectedResult: FixResult{
				ParentResult: ParentUpdateNoUpdateAvailable,
				BumpResult:   BumpSuccess,
			},
			expectedVuln: vulnNew,
		},
		{
			name:        "parent without tagged version: the bump does not fix the finding",
			vulnVersion: vulnOld,
			newerVuln:   vulnNew,
			vulnerable:  []string{vulnOld, vulnNew},
			expectedResult: FixResult{
				ParentResult: ParentUpdateNoUpdateAvailable,
				BumpResult:   BumpDidNotFixVulnerability,
				Ignored:      true,
			},
			expectedVuln:   vulnOld,
			expectedIgnore: true,
		},
		{
			name:        "parent replaced by a fork: the bump fixes the finding",
			vulnVersion: vulnOld,
			newerVuln:   vulnNew,
			replaced:    true,
			vulnerable:  []string{vulnOld},
			expectedResult: FixResult{
				ParentResult: ParentUpdateNoUpdateAvailable,
				BumpResult:   BumpSuccess,
			},
			expectedVuln: vulnNew,
		},
		{
			name:        "parent replaced by a fork: the bump does not fix the finding",
			vulnVersion: vulnOld,
			newerVuln:   vulnNew,
			replaced:    true,
			vulnerable:  []string{vulnOld, vulnNew},
			expectedResult: FixResult{
				ParentResult: ParentUpdateNoUpdateAvailable,
				BumpResult:   BumpDidNotFixVulnerability,
				Ignored:      true,
			},
			expectedVuln:   vulnOld,
			expectedIgnore: true,
		},
		{
			name:        "vulnerable module without tagged version is ignored",
			vulnVersion: pseudoVersion,
			vulnerable:  []string{pseudoVersion},
			expectedResult: FixResult{
				ParentResult: ParentNotTried,
				BumpResult:   BumpNotTried,
				Ignored:      true,
			},
			expectedVuln:   pseudoVersion,
			expectedIgnore: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			proxy := gomodtest.NewProxy(t)
			for _, v := range []string{tc.vulnVersion, tc.newerVuln} {
				if v == "" {
					continue
				}
				gomodtest.WriteModule(t, proxy, vulnModule, v, "module example.com/vuln\n\ngo 1.21\n", map[string]string{
					vulnSourceFile: "package vuln\n\nfunc Name() string { return \"vuln\" }\n",
				})
			}
			cwd := t.TempDir()
			writeApp(t, proxy, cwd, tc.vulnVersion, tc.replaced)

			fakeScan(t, tc.vulnerable)
			history, err := revisions.BuildHistory(cwd)
			require.NoError(t, err)

			p := nancy.VulnerablePackage{
				Name:            vulnModule,
				Version:         modules.SemanticVersion(tc.vulnVersion),
				Vulnerabilities: []nancy.Vulnerability{{ID: cve}},
			}
			logger := pterm.DefaultLogger.WithWriter(io.Discard)

			result, _, err := FixVulnerablePackage(logger, cwd, p, history, nancy.IgnorePolicy{})
			require.NoError(t, err)
			if result.isFixed() && !result.Ignored {
				require.NotNil(t, result.verifiedScan)
				require.Empty(t, result.verifiedScan.Vulnerable)
			} else {
				require.Nil(t, result.verifiedScan)
			}
			result.verifiedScan = nil
			require.Equal(t, tc.expectedResult, result)
			require.Equal(t, tc.expectedVuln, requiredVersion(t, cwd, vulnModule))

			ignore, err := os.ReadFile(filepath.Clean(filepath.Join(cwd, DefaultNancyIgnorePath)))
			if tc.expectedIgnore {
				require.NoError(t, err)
				require.True(t, strings.HasPrefix(string(ignore), cve+" "), "ignore file: %q", ignore)
			} else {
				require.True(t, os.IsNotExist(err), "expected no ignore file, got %q", ignore)
			}
		})
	}
}

// writeApp writes the module under test, which imports the fork, and the fork,
// which requires example.com/vuln at vulnVersion.
func writeApp(t *testing.T, proxy, cwd, vulnVersion string, replaced bool) {
	t.Helper()

	// a replacement declares the path of the module it replaces
	forkPath := "example.com/fork"
	goMod := "module example.com/app\n\ngo 1.21\n\nrequire example.com/fork " + pseudoVersion + "\n"
	if replaced {
		forkPath = "example.com/upstream"
		// like github.com/kagent-dev/kagent/go, the upstream is on the proxy
		// without a tagged version
		gomodtest.WriteModule(t, proxy, forkPath, pseudoVersion, "module "+forkPath+"\n\ngo 1.21\n", nil)
		goMod = "module example.com/app\n\ngo 1.21\n\nrequire example.com/upstream v0.0.0\n\nreplace example.com/upstream => example.com/fork " + pseudoVersion + "\n"
	}

	gomodtest.WriteModule(t, proxy, "example.com/fork", pseudoVersion, "module "+forkPath+"\n\ngo 1.21\n\nrequire example.com/vuln "+vulnVersion+"\n", map[string]string{
		"fork.go": "package fork\n\nimport \"example.com/vuln\"\n\nfunc Name() string { return vuln.Name() }\n",
	})
	gomodtest.WriteFile(t, filepath.Join(cwd, "go.mod"), goMod)
	gomodtest.WriteFile(t, filepath.Join(cwd, "main.go"), "package main\n\nimport fork \""+forkPath+"\"\n\nfunc main() { println(fork.Name()) }\n")
	// a repository under remediation has a complete go.sum
	var stdout, stderr bytes.Buffer
	require.NoError(t, gocli.CallGo(gocli.GoConfig{Cwd: cwd}, &stdout, &stderr, "mod", "tidy"))
}

// fakeScan reports example.com/vuln as vulnerable while the module under test
// requires one of the given versions.
func fakeScan(t *testing.T, vulnerable []string) *int {
	t.Helper()

	original := scan
	t.Cleanup(func() { scan = original })
	calls := 0

	scan = func(_ *pterm.Logger, dir string) (nancy.ScanResult, error) {
		calls++
		result := nancy.ScanResult{Audited: 1, Complete: true}
		ignore, err := os.ReadFile(filepath.Clean(filepath.Join(dir, DefaultNancyIgnorePath)))
		require.True(t, err == nil || os.IsNotExist(err))
		if strings.Contains(string(ignore), cve+" until=") {
			result.Matched = map[string]bool{cve: true}
			return result, nil
		}
		version := requiredVersion(t, dir, vulnModule)
		for _, v := range vulnerable {
			if v == version {
				result.Vulnerable = []nancy.VulnerablePackage{{
					Name:            vulnModule,
					Version:         modules.SemanticVersion(version),
					Vulnerabilities: []nancy.Vulnerability{{ID: cve}},
				}}
				break
			}
		}
		return result, nil
	}
	return &calls
}

func requiredVersion(t *testing.T, cwd, path string) string {
	t.Helper()

	for _, r := range gomodtest.ReadGoMod(t, cwd).Require {
		if r.Mod.Path == path {
			return r.Mod.Version
		}
	}
	t.Fatalf("go.mod does not require %s", path)
	return ""
}

func TestFixReusesOnlyVerifiedScans(t *testing.T) {
	for _, testCase := range []struct {
		name             string
		newerVuln        bool
		parentVuln       string
		brokenVuln       bool
		brokenParent     bool
		stillVulnerable  bool
		failVerification bool
		expectedVersion  string
		expectedIgnored  bool
		expectedScans    int
	}{
		{name: "successful bump", newerVuln: true, expectedVersion: vulnNew, expectedScans: 2},
		{name: "successful parent update", newerVuln: true, parentVuln: vulnNew, expectedVersion: vulnNew, expectedScans: 2},
		{name: "ineffective parent and bump require a scan after ignoring", newerVuln: true, parentVuln: vulnOld, stillVulnerable: true, expectedVersion: vulnOld, expectedIgnored: true, expectedScans: 4},
		{name: "ineffective bump requires a scan after ignoring", newerVuln: true, stillVulnerable: true, expectedVersion: vulnOld, expectedIgnored: true, expectedScans: 3},
		{name: "broken bump requires a scan after rollback and ignoring", newerVuln: true, brokenVuln: true, expectedVersion: vulnOld, expectedIgnored: true, expectedScans: 3},
		{name: "broken parent update then successful bump", newerVuln: true, parentVuln: vulnNew, brokenParent: true, expectedVersion: vulnNew, expectedScans: 2},
		{name: "no update requires a scan after ignoring", expectedVersion: vulnOld, expectedIgnored: true, expectedScans: 2},
		{name: "failed verification rolls back", newerVuln: true, failVerification: true, expectedVersion: vulnOld, expectedScans: 2},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			proxy := gomodtest.NewProxy(t)
			gomodtest.WriteModule(t, proxy, vulnModule, vulnOld, "module example.com/vuln\n\ngo 1.21\n", map[string]string{
				vulnSourceFile: "package vuln\n\nfunc Name() string { return \"vuln\" }\n",
			})
			if testCase.newerVuln {
				source := "package vuln\n\nfunc Name() string { return \"fixed\" }\n"
				if testCase.brokenVuln {
					source = "package vuln\n\nfunc Name() string { return missing }\n"
				}
				gomodtest.WriteModule(t, proxy, vulnModule, vulnNew, "module example.com/vuln\n\ngo 1.21\n", map[string]string{vulnSourceFile: source})
			}
			cwd := t.TempDir()
			writeApp(t, proxy, cwd, vulnOld, false)
			if testCase.parentVuln != "" {
				source := "package fork\n\nimport \"example.com/vuln\"\n\nfunc Name() string { return vuln.Name() }\n"
				if testCase.brokenParent {
					source = "package fork\n\nfunc Name() string { return missing }\n"
				}
				gomodtest.WriteModule(t, proxy, "example.com/fork", "v0.1.0", "module example.com/fork\n\ngo 1.21\n\nrequire example.com/vuln "+testCase.parentVuln+"\n", map[string]string{"fork.go": source})
			}
			vulnerable := []string{vulnOld}
			if testCase.stillVulnerable {
				vulnerable = append(vulnerable, vulnNew)
			}
			scans := fakeScan(t, vulnerable)
			if testCase.failVerification {
				fake := scan
				scan = func(logger *pterm.Logger, directory string) (nancy.ScanResult, error) {
					result, err := fake(logger, directory)
					if *scans == 2 {
						return nancy.ScanResult{}, errors.New("scan unavailable")
					}
					return result, err
				}
			}
			logger := pterm.DefaultLogger.WithFormatter(pterm.LogFormatterJSON).WithWriter(io.Discard)
			err := Fix(logger, cwd, nancy.IgnorePolicy{})
			require.NoError(t, err)
			require.Equal(t, testCase.expectedScans, *scans)
			require.Equal(t, testCase.expectedVersion, requiredVersion(t, cwd, vulnModule))
			if testCase.expectedIgnored {
				content, err := os.ReadFile(filepath.Clean(filepath.Join(cwd, DefaultNancyIgnorePath)))
				require.NoError(t, err)
				require.Contains(t, string(content), cve+" until=")
			} else {
				require.NoFileExists(t, filepath.Join(cwd, DefaultNancyIgnorePath))
			}
		})
	}
}

func TestFixIgnoreCleanupPolicy(t *testing.T) {
	for _, pruneUnused := range []bool{false, true} {
		t.Run(fmt.Sprintf("prune unused=%t", pruneUnused), func(t *testing.T) {
			directory := t.TempDir()
			gomodtest.WriteFile(t, filepath.Join(directory, "go.mod"), "module example.com/app\n\ngo 1.21\n")
			gomodtest.WriteFile(t, filepath.Join(directory, "go.sum"), "")
			active := "# comment\n\nCVE-2022-29153 # permanent\nCVE-2021-00001until=2099-12-01\n"
			unmatched := "CVE-2020-00001 until=2099-12-01 # Linux-only dependency\n"
			gomodtest.WriteFile(t, filepath.Join(directory, DefaultNancyIgnorePath), active+unmatched+"CVE-2019-00001 until=2000-01-01\n")
			generated := "CVE-2018-00001 until=2000-01-01\n"
			generatedPath := filepath.Join(directory, ".nancy-ignore.generated")
			gomodtest.WriteFile(t, generatedPath, generated)
			original := scan
			t.Cleanup(func() { scan = original })
			calls := 0
			scan = func(_ *pterm.Logger, _ string) (nancy.ScanResult, error) {
				calls++
				return nancy.ScanResult{Audited: 3, Complete: true, Matched: map[string]bool{"CVE-2022-29153": true, "CVE-2021-00001": true}}, nil
			}
			logger := pterm.DefaultLogger.WithFormatter(pterm.LogFormatterJSON).WithWriter(io.Discard)
			require.NoError(t, Fix(logger, directory, nancy.IgnorePolicy{PruneUnused: pruneUnused}))
			require.Equal(t, 1, calls)
			content, err := os.ReadFile(filepath.Clean(filepath.Join(directory, DefaultNancyIgnorePath)))
			require.NoError(t, err)
			expected := active
			if !pruneUnused {
				expected += unmatched
			}
			require.Equal(t, expected, string(content))
			content, err = os.ReadFile(filepath.Clean(generatedPath))
			require.NoError(t, err)
			require.Equal(t, generated, string(content))
		})
	}
}
