package encryption

import (
	"crypto/sha256"
	"encoding/hex"
)

func Hash(s string) string {
	hashBytes := sha256.Sum256([]byte(s))

	return hex.EncodeToString(hashBytes[:])
}
