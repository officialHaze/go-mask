package masking

import (
	"fmt"

	"github.com/officialHaze/go-mask/encryption"
)

const fixedMaskPlaceholder = "******"

// This method masks any email by a given format and returns the masked value and its secret
func MaskEmailByFormat(f EmailMaskFormat, email, maskingKey string) (masked string, secret string, err error) {
	// Mask the email
	maskedEmail, err := maskEmailBy(f, email)
	if err != nil {
		return "", "", fmt.Errorf("email masking failed: %w", err)
	}

	// Generate a mask secret by encrypting the original email
	emailEncrypted, err := encryption.Encrypt(email, []byte(maskingKey))
	if err != nil {
		return "", "", fmt.Errorf("email encryption failed: %w", err)
	}

	return maskedEmail, emailEncrypted, nil
}

// This method unmasks a masked value by its secret
func Unmask(secret, key string) (string, error) {
	// Decrypt the secret (encrypted data)
	decryptedVal, err := encryption.Decrypt(secret, []byte(key))
	if err != nil {
		return "", fmt.Errorf("masked data decryption failed: %w", err)
	}

	return decryptedVal, nil
}
