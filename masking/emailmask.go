// All masks follow a fixed length approach to complicate reconnaisance practices
// and strengthen the mask.
package masking

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

type EmailMaskFormat string

// Defined errors
var (
	ErrInvalidEmail              error = errors.New("invalid email address")
	ErrUndefinedEmailMaskHandler error = errors.New("undefined email mask handler")
)

// Different email masking formats
const (
	// Keep (F)irst (1) char from (U)sername and (F)irst (1) char from (D)omain
	EmailMaskFormatF1UF1D EmailMaskFormat = "FormatF1UF1D"
	// Keep (F)irst (2) chars from (U)sername and (F)irst (1) char from (D)omain
	EmailMaskFormatF2UF1D EmailMaskFormat = "FormatF2UF1D"
)

type emailmaskhandler func(string, string) (string, error)

// Email mask handlers by format
var emailMaskHandlersByFormat map[EmailMaskFormat]emailmaskhandler = map[EmailMaskFormat]emailmaskhandler{
	EmailMaskFormatF1UF1D: handleEmailMaskFormatF1UF1D,
	EmailMaskFormatF2UF1D: handleEmailMaskFormatF2UF1D,
}

// Mask email as per the provided format
func maskEmailBy(format EmailMaskFormat, email string) (string, error) {
	// validate the email first
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return "", ErrInvalidEmail
	}
	parsedEmail := addr.Address

	// split the email into username and domain
	username := strings.Split(parsedEmail, "@")[0]
	domain := strings.Split(parsedEmail, "@")[1]

	if handler, exists := emailMaskHandlersByFormat[format]; exists {
		return handler(username, domain)
	}

	return "", ErrUndefinedEmailMaskHandler
}

// =======================================
// Email mask handlers by format
// =======================================
// Handle masking by EmailMaskFormatF1UF1D
func handleEmailMaskFormatF1UF1D(username, domain string) (string, error) {
	// extract required chars
	usernameExtracted := username[0:1]
	domainExtracted := domain[0:1]

	fmt.Printf("Extracted Username: %s; Extracted Domain: %s\n", usernameExtracted, domainExtracted)

	// mask the username and domain separately
	maskedUsername := usernameExtracted + fixedMaskPlaceholder
	maskedDomain := domainExtracted + fixedMaskPlaceholder

	fmt.Printf("Masked Username: %s; Masked Domain: %s\n", maskedUsername, maskedDomain)

	// join to form the original email address format
	maskedJoined := maskedUsername + "@" + maskedDomain

	return maskedJoined, nil
}

// Handle masking by EmailMaskFormatF2UF1D
func handleEmailMaskFormatF2UF1D(username, domain string) (string, error) {
	// extract required chars
	maxExtractionLen := min(2, len(username)) // to avoid out of range errors
	usernameExtracted := username[0:maxExtractionLen]
	domainExtracted := domain[0:1]

	fmt.Printf("Extracted Username: %s; Extracted Domain: %s\n", usernameExtracted, domainExtracted)

	// mask the username and domain separately
	maskedUsername := usernameExtracted + fixedMaskPlaceholder
	maskedDomain := domainExtracted + fixedMaskPlaceholder

	fmt.Printf("Masked Username: %s; Masked Domain: %s\n", maskedUsername, maskedDomain)

	// join to form the original email address format
	maskedJoined := maskedUsername + "@" + maskedDomain

	return maskedJoined, nil
}
