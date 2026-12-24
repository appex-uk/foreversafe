package hosted

import (
	"errors"
	"io"
	"net/http"
	"strings"
)

const (
	MaxRootBodyBytes   = 8 << 20
	MaxHeaderBodyBytes = 8 << 20
	MaxItemBodyBytes   = 3 << 20
)

func ObjectBodyLimit(objectID string) int64 {
	if strings.HasPrefix(objectID, "item.") {
		return MaxItemBodyBytes
	}
	if strings.HasPrefix(objectID, "compartment.") {
		return MaxHeaderBodyBytes
	}
	return MaxRootBodyBytes
}

func ReadObjectBody(body io.Reader, objectID string) ([]byte, error) {
	limit := ObjectBodyLimit(objectID)
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			return nil, ErrTooLarge
		}
		return nil, err
	}
	return data, nil
}
