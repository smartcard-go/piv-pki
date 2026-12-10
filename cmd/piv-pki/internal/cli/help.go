package cli

var commandExamples = map[string]string{
	"": "piv-pki init -o 'Example Org' --agency-code 1234 --system-code 5678\n" +
		"piv-pki readers\n" +
		"piv-pki enroll --cardholder alice.json --facial-image alice.jpg\n" +
		"piv-pki verify",
	"init": "piv-pki -C ./pki init -o 'Example Org' --country SE --agency-code 1234 --system-code 5678\n" +
		"piv-pki -C ./pki init --profile piv-i -o 'Example Corp' --base-url http://pki.example.com/piv",
	"ca list": "piv-pki ca list\n" +
		"piv-pki --json ca list",
	"ca ocsp-responder": "piv-pki ca ocsp-responder\n" +
		"piv-pki ca ocsp-responder --issuer issuing-ca-2026",
	"list": "piv-pki list\n" +
		"piv-pki --json list",
	"enroll": "piv-pki enroll --cardholder alice.json --facial-image alice.jpg --test-fingerprints\n" +
		"piv-pki -r 0 enroll --resume 550e8400-e29b-41d4-a716-446655440000 --max-object-size 3052",
	"verify": "piv-pki verify\n" +
		"piv-pki -r 0 verify --no-pin\n" +
		"piv-pki --json verify",
	"serve": "piv-pki serve --listen 127.0.0.1:8080",
	"revoke": "piv-pki revoke --serial 1A2B3C --reason superseded\n" +
		"piv-pki revoke --card 550e8400-e29b-41d4-a716-446655440000 --reason key-compromise",
	"crl": "piv-pki crl\n" +
		"piv-pki crl --ca issuing-ca-2026 --days 7",
	"readers": "piv-pki readers\n" +
		"piv-pki --json readers",
	"config show": "piv-pki config show\n" +
		"piv-pki --json config show",
}
