package masking

import (
	"fmt"

	"github.com/officialHaze/go-mask/encryption"
	"github.com/officialHaze/go-mask/steganography"
)

const fixedMaskPlaceholder = "******"

func MaskEmailByFormat(f EmailMaskFormat, email, maskingKey string) (string, error) {
	// Mask the email
	maskedEmail, err := maskEmailBy(f, email)
	if err != nil {
		return "", fmt.Errorf("email masking failed: %w", err)
	}

	// Encrypt the original email
	emailEncrypted, err := encryption.Encrypt(email, []byte(maskingKey))
	if err != nil {
		return "", fmt.Errorf("email encryption failed: %w", err)
	}

	// Encode the encrypted email inside the masked one (steganography)
	emailEncoded := steganography.Encode(maskedEmail, emailEncrypted)

	return emailEncoded, nil
}

func Unmask(masked, maskingKey string) (string, error) {
	// Decode the masked content to get the encrypted data
	decoded, err := steganography.Decode(masked)
	if err != nil {
		return "", fmt.Errorf("unmasking failed: %w", err)
	}

	// Decrypt the encrypted data found while decoding the masked value
	decryptedVal, err := encryption.Decrypt(decoded, []byte(maskingKey))
	if err != nil {
		return "", fmt.Errorf("masked data decryption failed: %w", err)
	}

	return decryptedVal, nil
}
