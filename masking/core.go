package masking

import (
	"fmt"

	"github.com/officialHaze/go-mask/encryption"
)

const fixedMaskPlaceholder = "******"

func MaskEmailByFormat(f EmailMaskFormat, email, maskingKey string) (string, string, error) {
	// Mask the email
	maskedEmail, err := maskEmailBy(f, email)
	if err != nil {
		return "", "", fmt.Errorf("email masking failed: %w", err)
	}

	// Encrypt the original email
	emailEncrypted, err := encryption.Encrypt(email, []byte(maskingKey))
	if err != nil {
		return "", "", fmt.Errorf("email encryption failed: %w", err)
	}

	return maskedEmail, emailEncrypted, nil
}

func Unmask(secret, key string) (string, error) {
	// Decrypt the encrypted data found while decoding the masked value
	decryptedVal, err := encryption.Decrypt(secret, []byte(key))
	if err != nil {
		return "", fmt.Errorf("masked data decryption failed: %w", err)
	}

	return decryptedVal, nil
}
