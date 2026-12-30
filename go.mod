module SoloMail

go 1.27

require (
	DNS-01-certificates v0.0.0
	Go-CI-checks v0.0.0
	PBKDF2-passwords v0.0.0
	blitiri.com.ar/go/spf v1.6.0
	github.com/emersion/go-imap/v2 v2.0.0-beta.10
	github.com/emersion/go-msgauth v0.7.1
	github.com/emersion/go-sasl v0.0.0-20241020182733-b788ff22d5a6
	github.com/emersion/go-smtp v0.26.0
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
)

require github.com/emersion/go-message v0.18.2 // indirect

replace DNS-01-certificates => ../DNS-01-certificates

replace Go-CI-checks => ../Go-CI-checks

replace PBKDF2-passwords => ../PBKDF2-passwords
