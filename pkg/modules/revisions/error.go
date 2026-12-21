package revisions

import "errors"

var errInvalidRevision = errors.New("invalidRevisionError")

func IsInvalidRevision(err error) bool {
	return errors.Is(err, errInvalidRevision)
}
