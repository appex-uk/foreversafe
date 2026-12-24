package hosted

import "strconv"

func ParseWritePreconditions(ifMatch, ifNoneMatch *string) (uint64, bool, error) {
	if ifMatch == nil && ifNoneMatch == nil {
		return 0, false, ErrPreconditionRequired
	}
	if ifMatch != nil && ifNoneMatch != nil {
		return 0, false, ErrInvalidPrecondition
	}
	if ifNoneMatch != nil {
		if *ifNoneMatch != "*" {
			return 0, false, ErrInvalidPrecondition
		}
		return 0, true, nil
	}
	value := *ifMatch
	if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' || value[1] < '1' || value[1] > '9' {
		return 0, false, ErrInvalidPrecondition
	}
	for i := 2; i < len(value)-1; i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false, ErrInvalidPrecondition
		}
	}
	version, err := strconv.ParseUint(value[1:len(value)-1], 10, 64)
	if err != nil {
		return 0, false, ErrInvalidPrecondition
	}
	return version, false, nil
}

func FormatVersionETag(version uint64) string {
	return `"` + strconv.FormatUint(version, 10) + `"`
}
