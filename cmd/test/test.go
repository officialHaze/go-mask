package main

import (
	"fmt"

	"officialHaze/github.com/go-mask/masking"
)

var emails []string = []string{
	"moinak@seconova.ai",
	"a@g.com",
}

func main() {
	_32ByteKey := "nothing_is_true_everything_is_pe"
	maskedEmails := make([]string, 0, len(emails))

	// Test email masking
	for _, email := range emails {
		testEmailMasking(email, _32ByteKey, &maskedEmails)
	}

	// Test email unmasking
	for _, me := range maskedEmails {
		testEmailUnmasking(me, _32ByteKey)
	}
}

func testEmailMasking(email, maskingKey string, maskedEmails *[]string) {
	fmt.Println("Test: Email Masking")
	fmt.Printf("Testing: %s\n", email)

	masked, err := masking.MaskEmailByFormat(masking.EmailMaskFormatF2UF1D, email, maskingKey)
	if err != nil {
		fmt.Printf("Test Failed: %s\n", err.Error())
		return
	}

	*maskedEmails = append(*maskedEmails, masked)

	fmt.Printf("Test Passed: %s\n\n", masked)
}

func testEmailUnmasking(maskedEmail, maskingKey string) {
	fmt.Println("Test: Email Unmasking")
	fmt.Printf("Testing: %s\n", maskedEmail)

	unmasked, err := masking.Unmask(maskedEmail, maskingKey)
	if err != nil {
		fmt.Printf("Test Failed: %s\n", err.Error())
		return
	}

	fmt.Printf("Test Passed: %s\n\n", unmasked)
}
