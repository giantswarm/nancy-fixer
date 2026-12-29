package modules

import "errors"

var errInvalidSemVer = errors.New("invalidSemVerError")

func IsInvalidSemVerError(err error) bool {
	return errors.Is(err, errInvalidSemVer)
}

var errInvalidDependencyLine = errors.New("invalidDependencyLineError")

func IsInvalidDependencyLineError(err error) bool {
	return errors.Is(err, errInvalidDependencyLine)
}

var errInvalidModuleList = errors.New("invalidModuleListError")

func IsInvalidModuleListError(err error) bool {
	return errors.Is(err, errInvalidModuleList)
}

var errNoVersionsFound = errors.New("noVersionsFoundError")

func IsNoVersionsFoundError(err error) bool {
	return errors.Is(err, errNoVersionsFound)
}

var errGoModTidy = errors.New("goModTidyError")

func IsGoModTidyError(err error) bool {
	return errors.Is(err, errGoModTidy)
}
