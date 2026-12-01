package fix

import (
	"fmt"
	"path"

	errors_ "errors"

	"github.com/pkg/errors"
	"github.com/pterm/pterm"

	"github.com/giantswarm/nancy-fixer/pkg/logging"
	"github.com/giantswarm/nancy-fixer/pkg/modules"
	"github.com/giantswarm/nancy-fixer/pkg/modules/revisions"
	"github.com/giantswarm/nancy-fixer/pkg/nancy"
)

const DefaultNancyIgnorePath = ".nancy-ignore"

var scan = nancy.Scan

func Fix(logger *pterm.Logger, cwd string, policy nancy.IgnorePolicy) error {
	logger.Info("Gathering vulnerable packages")

	logger.Debug("Calling nancy to find vulnerabilities for path: ", logger.Args("cwd", cwd))
	result, err := scan(logger, cwd)
	if err != nil {
		return errors.Cause(err)
	}
	vulnerablePackages := result.Vulnerable

	logger.Info(fmt.Sprintf("Found %d vulnerable packages", len(vulnerablePackages)))

	history, err := revisions.BuildHistory(cwd)
	if err != nil {
		return errors.Cause(err)
	}

	fixReasonSummary := makeFixReasonsummary()
	overdueIgnores := map[string]nancy.OverdueIgnore{}

	for len(vulnerablePackages) > 0 {
		p := vulnerablePackages[0]
		before, err := history.PushRevision(fmt.Sprintf("Fix %s", p.Name))
		if err != nil {
			return errors.Cause(err)
		}

		logging.LogSection(logger, fmt.Sprintf("Fixing %s@%s", p.Name, p.Version))

		fixResult, overdue, err := FixVulnerablePackage(logger, cwd, p, history, policy)
		fixReasonSummary = fixReasonSummary.Update(fixResult)
		for _, o := range overdue {
			overdueIgnores[o.CVE] = o
		}

		if err != nil {
			logger.Error(
				fmt.Sprintf(
					"Error while fixing %s@%s\n",
					p.Name,
					p.Version,
				),
			)

			// We want to know what failed when running on CI without enabling debug
			logger.Error(err.Error())

			logger.Debug(fmt.Sprintf("Restoring state before fix for %s@%s\n", p.Name, p.Version))
			oErr := history.GotoRevision(before)
			if oErr != nil {
				return errors.Cause(errors_.Join(err, oErr))
			}

			// Remove item from vulnerable packages for now
			// This avoid looping forever on the same element and the item will be re-introduced in the next successful run
			arrayLenght := len(vulnerablePackages)
			if arrayLenght > 1 {
				vulnerablePackages[0] = vulnerablePackages[arrayLenght-1]
				vulnerablePackages = vulnerablePackages[:arrayLenght-1]
				continue
			} else {
				// There is nothing else in the package list, don't re-iterate
				break
			}
		}

		// refresh list of vulnerable packages, as the fix might have
		// impacted other vulnerable packages
		if fixResult.verifiedScan != nil {
			result = *fixResult.verifiedScan
		} else {
			result, err = scan(logger, cwd)
			if err != nil {
				return errors.Cause(err)
			}
		}
		vulnerablePackages = result.Vulnerable

		logger.Debug(fmt.Sprintf("%d vulnerable packages remaining", len(vulnerablePackages)))

	}

	removedIgnores, err := nancy.PruneIgnores(path.Join(cwd, DefaultNancyIgnorePath), result, policy)
	if err != nil {
		return errors.Cause(err)
	}

	logging.LogSection(logger, "Summary")
	LogFixReasonSummary(logger, fixReasonSummary)
	LogOverdueIgnores(logger, overdueIgnores)
	LogRemovedIgnores(logger, removedIgnores)

	return nil
}

func FixVulnerablePackage(
	logger *pterm.Logger,
	cwd string,
	p nancy.VulnerablePackage,
	history *revisions.History,
	policy nancy.IgnorePolicy,
) (FixResult, []nancy.OverdueIgnore, error) {
	fixResult := makeEmptyFixResult()

	moduleName, err := modules.GetModuleName(cwd)
	if err != nil {
		return fixResult, nil, errors.Cause(err)
	}

	newestVersion, updateAvailable, err := checkUpdateAvailable(logger, p.ToPackage())
	if err != nil {
		return fixResult, nil, errors.Cause(err)
	}

	if updateAvailable {
		logger.Info(fmt.Sprintf("Update available: %v", newestVersion))

	} else {
		logger.Info("No update available")
	}

	if updateAvailable {
		beforeUpdate, err := history.PushRevision(fmt.Sprintf("Updating %s", p.Name))
		if err != nil {
			return fixResult, nil, errors.Cause(err)
		}

		updateResult, err := performUpdateSteps(logger, cwd, p, moduleName, newestVersion, history)
		fixResult = fixResult.injectUpdateResult(updateResult)

		if fixResult.isFixed() {
			return fixResult, nil, nil
		}

		// update failed - rollback changes
		oErr := history.GotoRevision(beforeUpdate)
		if oErr != nil {
			return fixResult, nil, errors.Cause(errors_.Join(err, oErr))
		}

		if err != nil {
			return fixResult, nil, errors.Cause(err)
		}

	}

	// everything else failed - ignore the vulnerability
	logger.Info(fmt.Sprintf("Ignoring %s@%s", p.Name, p.Version))
	fixResult.Ignored = true
	overdue, err := nancy.IgnoreVulnerabilities(
		p.Vulnerabilities,
		p,
		path.Join(cwd, DefaultNancyIgnorePath),
		policy,
	)
	if err != nil {
		return fixResult, nil, errors.Cause(err)
	}
	return fixResult, overdue, nil
}

// checkUpdateAvailable reports no update for a module without a tagged
// version, such as a fork pinned by a replace at a pseudo-version: there is
// nothing to update it to, so the fix goes on with the next step.
func checkUpdateAvailable(
	logger *pterm.Logger,
	p modules.Package,
) (newestVersion modules.SemanticVersion, updateAvailable bool, err error) {
	newestVersion, err = modules.GetNewestVersion(p.Name)
	if modules.IsNoVersionsFoundError(err) {
		logger.Info(
			"No tagged version, pseudo-version pin ",
			logger.Args("module", p.Name, "version", p.Version),
		)
		return newestVersion, false, nil
	}
	if err != nil {
		return newestVersion, false, errors.Cause(err)
	}
	updateAvailable = p.Version.LessThan(newestVersion)
	return newestVersion, updateAvailable, nil
}

func performUpdateSteps(
	logger *pterm.Logger,
	cwd string,
	p nancy.VulnerablePackage,
	moduleName modules.PackageName,
	newestVersion modules.SemanticVersion,
	history *revisions.History,
) (UpdateResult, error) {
	before, err := history.PushRevision(fmt.Sprintf("Updating parents of %s", p.Name))

	updateResult := makeEmptyUpdateResult()
	if err != nil {
		return updateResult, errors.Cause(err)
	}

	parentResult, verifiedScan, err := getAndUpdateParents(logger, cwd, p, moduleName)
	updateResult.ParentResult = parentResult

	if err != nil {
		return updateResult, errors.Cause(err)
	}

	if parentResult == ParentSuccess {
		updateResult.verifiedScan = verifiedScan
		return updateResult, nil
	}

	logger.Info("Parent update failed - trying to bump the vulnerable module")
	// rollback changes before bumping the vulnerable module itself
	err = history.GotoRevision(before)
	if err != nil {
		return updateResult, errors.Cause(err)
	}

	bumpResult, verifiedScan, err := bumpAndCheck(logger, cwd, p, newestVersion)
	updateResult.BumpResult = bumpResult
	updateResult.verifiedScan = verifiedScan

	if err != nil {
		return updateResult, errors.Cause(err)
	}

	switch bumpResult {
	case BumpSuccess:
		logger.Info("Bumping the vulnerable module successful")
	case BumpDidNotFixVulnerability:
		logger.Info("Bumping the vulnerable module did not fix vulnerability")
	case BumpBrokeBuild:
		logger.Info("Bumping the vulnerable module broke build")
	}

	return updateResult, nil
}

func getAndUpdateParents(
	logger *pterm.Logger,
	cwd string,
	p nancy.VulnerablePackage,
	moduleName modules.PackageName,
) (ParentUpdateResult, *nancy.ScanResult, error) {
	dependencyLinks, err := modules.BuildDependencyLinks(cwd)
	if err != nil {
		return ParentError, nil, errors.Cause(err)
	}
	reverseDependencyMap := modules.BuildReverseDependencyMap(dependencyLinks)

	rootParents := modules.FindRootParents(
		reverseDependencyMap,
		p.Name,
		p.Version,
		moduleName,
	)
	if len(rootParents) == 0 {
		logger.Error("No root parents found, but should always be at least one")
		return ParentError, nil, nil
	}

	LogParents(logger, rootParents, p.Name)

	result, err := updateParents(logger, cwd, rootParents)
	if result == ParentBrokeBuild ||
		result == ParentError ||
		result == ParentUpdateNoUpdateAvailable {
		return result, nil, errors.Cause(err)
	}

	isFixed, verifiedScan, err := checkVulnerabilityFixed(logger, cwd, p.Name)
	if err != nil {
		return ParentError, nil, errors.Cause(err)
	}
	if !isFixed {
		logger.Info("Updating parents did not fix vulnerability")
		return ParentDidNotFixVulnerability, nil, nil
	}
	logger.Info("Updating parents fixed vulnerability")
	return ParentSuccess, verifiedScan, nil

}

func updateParents(
	logger *pterm.Logger,
	cwd string,
	rootParents []modules.Package,
) (ParentUpdateResult, error) {
	for _, parent := range rootParents {
		result, err := updateParentAndCheck(logger, cwd, parent)

		switch result {
		case ParentError:
			return ParentError, errors.Cause(err)
		case ParentBrokeBuild:
			return ParentBrokeBuild, nil
		// a parent that cannot move (newest tag, or no tag at all) ends the
		// parent step: the caller rolls the parent updates back and bumps the
		// vulnerable module directly, so the remaining parents are not updated
		case ParentUpdateNoUpdateAvailable:
			return ParentUpdateNoUpdateAvailable, nil
		case ParentSuccess:
			continue

		}
	}
	return ParentSuccess, nil

}

func updateParentAndCheck(
	logger *pterm.Logger,
	cwd string,
	parent modules.Package,
) (ParentUpdateResult, error) {
	logger.Debug(
		"Checking updates for parent package ",
		logger.Args("parent", parent.Name, "version", parent.Version),
	)
	newestVersion, updateAvailable, err := checkUpdateAvailable(logger, parent)

	if err != nil {
		return ParentError, errors.Cause(err)
	}

	if !updateAvailable {
		logger.Info(
			"No update available for parent package ",
			logger.Args("parent", parent.Name, "version", parent.Version),
		)
		return ParentUpdateNoUpdateAvailable, nil
	}
	logger.Info(
		"Updating parent package ",
		logger.Args("parent", parent.Name, "version", parent.Version, "newVersion", newestVersion),
	)

	err = modules.UpdatePackage(cwd, parent.Name, newestVersion)
	if err != nil {
		// sometimes the build already breaks during an update
		// we assume that this is the case, because I don't know to differentiate atm
		logger.Debug("UpdatePackage failed, assuming broken build",
			logger.Args("parent", parent.Name, "version", newestVersion, "error", err.Error()))
		return ParentBrokeBuild, nil
	}

	vetOk, vetErr := modules.VetSuceeds(cwd)
	if !vetOk {
		logger.Info("Parent update broke build",
			logger.Args("parent", parent.Name, "error", vetErr))
		return ParentBrokeBuild, nil
	}
	return ParentSuccess, nil
}

type ParentUpdateResult int

const (
	ParentUpdateNoUpdateAvailable ParentUpdateResult = iota
	ParentBrokeBuild
	ParentDidNotFixVulnerability
	ParentSuccess
	ParentError
	ParentNotTried
)

// BumpResult is the outcome of bumping the vulnerable module itself with
// `go get <module>@<version>`. The fixer never writes a replace or exclude
// directive: `go install <module>@<version>` refuses a module carrying one.
type BumpResult int

const (
	BumpBrokeBuild BumpResult = iota
	BumpDidNotFixVulnerability
	BumpSuccess
	BumpError
	BumpNotTried
)

type SanityCheckResult int

type UpdateResult struct {
	BumpResult   BumpResult
	ParentResult ParentUpdateResult
	verifiedScan *nancy.ScanResult
}

func makeEmptyUpdateResult() UpdateResult {
	return UpdateResult{
		BumpResult:   BumpNotTried,
		ParentResult: ParentNotTried,
	}
}

type FixResult struct {
	BumpResult   BumpResult
	ParentResult ParentUpdateResult
	Ignored      bool
	verifiedScan *nancy.ScanResult
}

type FixReason int

const (
	ReasonNotFixed FixReason = iota
	ReasonFixedViaBump
	ReasonFixedViaParent
	ReasonIgnored
)

func (r FixReason) String() string {
	switch r {
	case ReasonNotFixed:
		return "not fixed"
	case ReasonFixedViaBump:
		return "fixed via bump"
	case ReasonFixedViaParent:
		return "fixed via parent"
	case ReasonIgnored:
		return "ignored"
	}
	return "unknown"
}

func (r FixResult) getFixReason() FixReason {
	if r.Ignored {
		return ReasonIgnored
	}
	if r.BumpResult == BumpSuccess {
		return ReasonFixedViaBump
	}
	if r.ParentResult == ParentSuccess {
		return ReasonFixedViaParent
	}
	return ReasonNotFixed
}

type FixReasonSummary struct {
	NotFixedCount       int
	FixedViaBumpCount   int
	FixedViaParentCount int
	IgnoredCount        int
}

func makeFixReasonsummary() FixReasonSummary {
	return FixReasonSummary{
		NotFixedCount:       0,
		FixedViaBumpCount:   0,
		FixedViaParentCount: 0,
		IgnoredCount:        0,
	}
}

func (r FixReasonSummary) String() string {
	return fmt.Sprintf(
		"not fixed: %d, fixed via bump: %d, fixed via parent: %d, ignored: %d",
		r.NotFixedCount,
		r.FixedViaBumpCount,
		r.FixedViaParentCount,
		r.IgnoredCount,
	)

}

func (r FixReasonSummary) Update(fixResult FixResult) FixReasonSummary {
	switch fixResult.getFixReason() {
	case ReasonNotFixed:
		r.NotFixedCount++
	case ReasonFixedViaBump:
		r.FixedViaBumpCount++
	case ReasonFixedViaParent:
		r.FixedViaParentCount++
	case ReasonIgnored:
		r.IgnoredCount++
	}
	return r
}

func makeEmptyFixResult() FixResult {
	return FixResult{
		BumpResult:   BumpNotTried,
		ParentResult: ParentNotTried,
		Ignored:      false,
	}
}

func (r FixResult) injectUpdateResult(updateResult UpdateResult) FixResult {
	r.BumpResult = updateResult.BumpResult
	r.ParentResult = updateResult.ParentResult
	r.verifiedScan = updateResult.verifiedScan
	return r
}

func (r FixResult) isFixed() bool {
	return r.BumpResult == BumpSuccess || r.ParentResult == ParentSuccess || r.Ignored
}

func bumpAndCheck(
	logger *pterm.Logger,
	cwd string,
	p nancy.VulnerablePackage,
	newestVersion modules.SemanticVersion,
) (BumpResult, *nancy.ScanResult, error) {
	err := modules.UpdatePackage(cwd, p.Name, newestVersion)
	if err != nil {
		// as for a parent update, a failing go get or go mod tidy means the
		// bump breaks the build
		logger.Debug("Bumping the vulnerable module failed, assuming broken build",
			logger.Args("package", p.Name, "version", newestVersion, "error", err.Error()))
		return BumpBrokeBuild, nil, nil
	}

	return performSanityCheck(logger, cwd, p.ToPackage())
}

func performSanityCheck(
	logger *pterm.Logger,
	cwd string,
	p modules.Package,
) (BumpResult, *nancy.ScanResult, error) {
	isFixed, verifiedScan, err := checkVulnerabilityFixed(logger, cwd, p.Name)
	if err != nil {
		return BumpError, nil, errors.Cause(err)
	}
	if !isFixed {
		return BumpDidNotFixVulnerability, nil, nil
	}

	vetOk, vetErr := modules.VetSuceeds(cwd)
	if !vetOk {
		logger.Debug("go vet failed after bump",
			logger.Args("package", p.Name, "error", vetErr))
		return BumpBrokeBuild, nil, nil
	}
	return BumpSuccess, verifiedScan, nil
}

func checkVulnerabilityFixed(
	logger *pterm.Logger,
	cwd string,
	name modules.PackageName,
) (bool, *nancy.ScanResult, error) {
	result, err := scan(logger, cwd)
	if err != nil {
		return false, nil, errors.Cause(err)
	}
	if nancy.VulnerablePackagesContain(result.Vulnerable, name) {
		return false, nil, nil
	}
	return true, &result, nil

}
