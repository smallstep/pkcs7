package pkcs7

import (
	"bytes"
	"encoding/pem"
	"errors"
	"testing"
)

// The fixtures in this file were created with OpenSSL 3.1.1, to test
// decrypting content encrypted by another implementation. They were created
// using:
//
//	openssl genrsa -traditional -out key.pem 2048
//	openssl req -x509 -key key.pem -out cert.pem -days 3650 \
//	  -subj "/O=Acme Co/CN=PKCS7 OpenSSL Test Recipient" \
//	  -addext subjectKeyIdentifier=hash
//	printf 'This is a test message encrypted using OpenSSL.\n' > msg.txt
//	head -c 2000 /dev/zero | tr '\0' 'A' > big.txt
//	openssl cms -encrypt -binary -in msg.txt -outform PEM [options] cert.pem
//
// with the options listed for each fixture. When the options include -recip,
// the trailing cert.pem argument is omitted.

const openSSLTestMessage = "This is a test message encrypted using OpenSSL.\n"

// openSSLRecipientFixture holds the recipient certificate and private key.
var openSSLRecipientFixture = `
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAuYtFISy2B0OwNrLk/5qq7ZBveaCZ67glrQEvRc63C+/OaVp1
H89FpxJOlPDfEjW/Kjuq0DPort6r0bsw7AT3u4Ey8iEWgKQEvpEULBpQpgoRhjuK
OhwrUqXr369nTpfw185RdRzpRr8Difzj5XFvCcf0bVaNdX/XStn9He8L4cy7zDsC
kQGO4I6dyM/DCspRH/2P/dntglku18IrXmVep1f0pdVblp1y9o6GEH+9c0dhwALY
2P1Tbyhm9Zh39PSY35Qk44f2/blWJL7YrWUK8pMSXM7cEOJ3Y0JSEp4p9HxvhNVQ
NtbDVjplx1Qw1FhNGu/XqDyaGCz8f1wV/assbQIDAQABAoIBAAgVs8xvQ1CWYs5E
sJ/GoIi7e3AETyYAnyZRCpCdzPITNUj37RSWwS/iJ1RsGSbqT/XKJcuZXMaJ41i/
MbGHFzhaDTCUaoOZIgUfveOcve445WyWRD6l+D6gsOIipXtnjtIIe8TWSVU7gNmk
EFYbbD2JM0hfC3OW6iL+fqitlYn1gSMaywiFD64nfvZkm/J6e/F9cFEWhiP3drJS
2nQxcUL1QoqYVGEHOs9+ohtxt7o99cEwcyTq7OLfE0n1/rwCLlUKJDhazchq41+n
+ObhziEJArZGP3JUKFoOfwv9QupaJIpB581KvTZumYRFY5RA8Jb2F0k4eurGJAvY
mnujjw0CgYEA59oBbH6g/Hjj/d3roKv5cjupewTfH+ShPjoyzKb6v8h+aL5bZqGB
91LODvIumPBzY/cJFXpEgcrZINaMEzqdIh81y4H5NmRDtSKm4XPdinAW67Btfcaq
zA89mXWz5CrKkpkOwiC3oOTh9gwA1uPkmiPxZq5n5OACleeeU5ss40sCgYEAzN6J
9OtfY3iBE/1WQN9FMZue9DRW/7ba31UyMAlVJ4Puep2PQ9+3irHvmF7J0jCAQxF7
Lru9HBEGMqKIuvejLzlJ8j5LamZNCbI3tdNrJJOnl6l0m4bDosNA1ayx9BCo2SZd
RmlTHTKzEs9a5SHcPaBsmC7kgNAzWgN3vvTaJCcCgYEAwZAWBDgrutxKq5VstHUf
CimZMuU8Smob29HGu2jkityd/GB/+kz4Lj1pXrz9/h0wmNKTOOUc8KcjYvD7fMpA
iU45IS/fmXNXu4+0dyC+Ymd2G0rt/kWwLjDDIq1LhD/dY0p5McUSyTaNF1eqE72r
CqzbSvhsMH58ah425mH0tcUCgYAgD3NncK4s0t7gUfT9kfMyIDhv3wD+Y489BAgm
nE9HL85SQfX5mTkP62ijX7IVwqFP3Zx5Y8fkbIWbxvO+zqIq8bwwvK7wp7HGoq01
NzC9OJ4xjcNB04UqI4Qx7CStHS5PTUGrky/+kcCUYP7IfNQKkOBtsGjx/6MJoyFK
MOcyYQKBgQCMnzbtnwlQyz3WKxxeWgb/ip7d1JwM1eG6Ks1uw/isQqrQrbApN1Hz
re3QwyD+Sz8FOK/WpnyC8nu7VKyCFyC6eRhgb72jrVKS1MqLrfRfzR6CrbapyORz
Cpij49kaARy6O7Swh/lVXyq/jO/tXAf4U4JDF+ZO4mf+wT/qn2+Zsg==
-----END RSA PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIIDUzCCAjugAwIBAgIUZkb8nof92aWxUwtY5KzHjE6F5pMwDQYJKoZIhvcNAQEL
BQAwOTEQMA4GA1UECgwHQWNtZSBDbzElMCMGA1UEAwwcUEtDUzcgT3BlblNTTCBU
ZXN0IFJlY2lwaWVudDAeFw0yNjExMjQxMjQyNDdaFw0zNjExMjExMjQyNDdaMDkx
EDAOBgNVBAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBS
ZWNpcGllbnQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC5i0UhLLYH
Q7A2suT/mqrtkG95oJnruCWtAS9FzrcL785pWnUfz0WnEk6U8N8SNb8qO6rQM+iu
3qvRuzDsBPe7gTLyIRaApAS+kRQsGlCmChGGO4o6HCtSpevfr2dOl/DXzlF1HOlG
vwOJ/OPlcW8Jx/RtVo11f9dK2f0d7wvhzLvMOwKRAY7gjp3Iz8MKylEf/Y/92e2C
WS7XwiteZV6nV/Sl1VuWnXL2joYQf71zR2HAAtjY/VNvKGb1mHf09JjflCTjh/b9
uVYkvtitZQrykxJcztwQ4ndjQlISnin0fG+E1VA21sNWOmXHVDDUWE0a79eoPJoY
LPx/XBX9qyxtAgMBAAGjUzBRMB8GA1UdIwQYMBaAFJMurOrfelO0jpstPa1mFAtF
2/6eMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFJMurOrfelO0jpstPa1mFAtF
2/6eMA0GCSqGSIb3DQEBCwUAA4IBAQBLM+a1/YCESNi6ZFZ0IS8wVwY0TFJe3Jst
Q6uJ2h43sqmWUS5u7SmHjs7tOe7FFysFrTGXj5YbSlJi3eTroRnM/gYd1GMJayZI
tiWtF/4Y6qgi8jP2zDo7zOs5LAOVimlgTyIveBtA6UGnQZHEFoKRhwSu4boxZ/Wo
fGAr1+rMum+uuBUsuNRsV6CxYgL20mEwTUMOrEcON6aH7I5uwhcArkwsEJAtBqi6
QZpdvp7XG4DUBbxIu4Hc5mtD3htu1O5EatcxBnAJs8KCX3Oq2ACaOJ/wwiFip/Cw
82reWYZRKFN9XGsunMQwnDeSK5TPfmd8qg4cwiiISivN7J1aYZTe
-----END CERTIFICATE-----
`

// openSSLDESCBCFixture: -des -provider legacy -provider default
var openSSLDESCBCFixture = `
-----BEGIN CMS-----
MIIB4QYJKoZIhvcNAQcDoIIB0jCCAc4CAQAxggFtMIIBaQIBADBRMDkxEDAOBgNV
BAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBSZWNpcGll
bnQCFGZG/J6H/dmlsVMLWOSsx4xOheaTMA0GCSqGSIb3DQEBAQUABIIBAHzht2aI
FV/cC1T/bi48EenGGPVHcXyJXCeEbAjt7boo5J9B0O9fsoszqg0V8uSEJCrXc9kN
Tl5qeFIblzigPTAzfSJWOXXE4GSjSSsklTgRfHR3db8gPfOJdvPkf0VoMUnZi1cX
xwHCbbnIZywj0HN730xjxkawTDlanojRRMN/8JpfJZ6SxW9rydISVF3h5mPYk8jQ
M9PJiUndX2FGCRUPJCgI8H/nu+B8pahnUaxBzPJweSZeSxQHUhLsxIjVOLY/eHns
IojQW4BcXZuPth29tZ8GNaf+chcyB6ZmFqi8Mz3+ZixMT3AZ4zSSIR5QmHrM3jD8
zIxV7YrTq0lb3pEwWAYJKoZIhvcNAQcBMBEGBSsOAwIHBAg3yVp5vWISo4A4zPr2
bSczjZGoAAMSEMZL4Q2sg0fwqvK3rMrZvtJGi2QzLWGm45lH9vInfqrNevNgv4Xn
uEE29BQ=
-----END CMS-----
`

// openSSLDESEDE3CBCFixture: -des3
var openSSLDESEDE3CBCFixture = `
-----BEGIN CMS-----
MIIB5AYJKoZIhvcNAQcDoIIB1TCCAdECAQAxggFtMIIBaQIBADBRMDkxEDAOBgNV
BAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBSZWNpcGll
bnQCFGZG/J6H/dmlsVMLWOSsx4xOheaTMA0GCSqGSIb3DQEBAQUABIIBAFZiVgCL
cbtgXpiQCd6EyTAcJ6xW8yH6Z8L8V5P2F4Oy3eqxvtNAbtzQin7238zBHjwEdysH
wpXKSsUYT/zHb0Q0zNao3Qi+5oJpreZJkrhXQDbGZjCgTdyCcr5UAniANtMdE0lu
FVvb02Kud2hHYaPpWlcZ1X+RkiKwOp8J+qOz5qNQkpaQwCwfqfhnnLH3E+cYrX8U
ELWun20Iti9e5x/L8Un9YSRzUDGfLyDuf69AmCPeIyVFTbsUazCdDve2FhZBa5IS
IG8/Jr1UlbZrIRnYr0Vw+cK2VWmvBAl3Pbk1TcmcNATkHjsChKDcHGnh8nsDoNe8
RcRMy8KxXFEK1AIwWwYJKoZIhvcNAQcBMBQGCCqGSIb3DQMHBAjB0/QNXUDtV4A4
YS2M6eGqmPVO3qn1w2nNHowS5+GeqHOZVZS4IVDcwOd9lNdsovHEhhixWJPsYwfI
/oQ0R15EXps=
-----END CMS-----
`

// openSSLAES128CBCFixture: -aes128
var openSSLAES128CBCFixture = `
-----BEGIN CMS-----
MIIB9QYJKoZIhvcNAQcDoIIB5jCCAeICAQAxggFtMIIBaQIBADBRMDkxEDAOBgNV
BAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBSZWNpcGll
bnQCFGZG/J6H/dmlsVMLWOSsx4xOheaTMA0GCSqGSIb3DQEBAQUABIIBAJM7JmOK
74QceVwHoK1dn1nTlG3XtZG0DBTAaUBcbzHzq4HkFzIWkf4jamKcVZmYoExj5bmP
Z2zTyv/Orclau5xnfCwLjhcmvRzWPXMBenk7iffYDxpD2KXai65c6ROmP8tPxQ/s
kDpvtLlwXTneSjr8lffEjLfrzN+gamoG6Zxdc5RPMZzkfH4/p/cGmoa9mQcgTLyx
giG50AKCSFPfmvm9WL7WTnz1gtDQYDIhVigBkPFoSvmeceTdgq4HSCaH9pC6Xqay
pwGznubi7++8pzsuMKNu6z59YOltCgZZHbJc30FyZ4PzyNwhGOD1YJn396BNdZQi
PbfqgtqnyO1XPmUwbAYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBAgQQ/VML2p+lN3sC
8GTvkd2vmIBAvStGnhtAGmC7WH5USb6Fm0nCJV75X8Vllhh9ayL8yYyyvzdmN0Pe
FlhBt3vS8Q0sMnLFlTTmbQ1XtaSFaDF14Q==
-----END CMS-----
`

// openSSLAES256CBCFixture: -aes256
var openSSLAES256CBCFixture = `
-----BEGIN CMS-----
MIIB9QYJKoZIhvcNAQcDoIIB5jCCAeICAQAxggFtMIIBaQIBADBRMDkxEDAOBgNV
BAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBSZWNpcGll
bnQCFGZG/J6H/dmlsVMLWOSsx4xOheaTMA0GCSqGSIb3DQEBAQUABIIBAK3X1Qhf
E6dxADtZO09zI2tiKNZwU0tBTT3bHhG/c23wGB6EmF0cvwfDFBLuMo3JoAJEHk7h
VnJPQY/1/gEtrZ3RlyqxyG7Y8GvbkH3MtLbA5rcxFsQ9O0x2aw3dEgR2Kg0o0xsv
OWPSfEAV5+YR2rEXCl4n5bt68C/xeJcD6yVkunJyG53w6f4KpgfYmSzdZtQjm1wV
1Me9ZEz1wXng8hqVRmxRA43hM3kMK+huTHU/OQQ7cwk97/a/HGQqdWXLcCZ86Uv8
zjJMZteT6LUDHQ8PJkGFxneYWpyXsBHrkVc20fcbBbRd/VIJ9SnpKcNIyJ6hWEcn
W+Cvq/WrytxLYOQwbAYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBKgQQURr+IoX5r3uX
Q9D/l+Hv/oBA72nlvcIUnrXmrsefFj+5uPrs8HszJmhSvb0XrE//RsQFcGBUuEsh
pCaMHPhjBSPCHHozGz+UcRBiUJDr54GIVw==
-----END CMS-----
`

// openSSLOAEPSHA384Fixture: -aes256 -recip cert.pem -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha384
var openSSLOAEPSHA384Fixture = `
-----BEGIN CMS-----
MIICIAYJKoZIhvcNAQcDoIICETCCAg0CAQAxggGYMIIBlAIBADBRMDkxEDAOBgNV
BAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBSZWNpcGll
bnQCFGZG/J6H/dmlsVMLWOSsx4xOheaTMDgGCSqGSIb3DQEBBzAroA0wCwYJYIZI
AWUDBAICoRowGAYJKoZIhvcNAQEIMAsGCWCGSAFlAwQCAgSCAQAk2iuS9FUURo0K
7DNippR78rpyNqaSLH0rz0okhu4SHGbkN7mkmJ1KYreSicH9Hs04BFtlk5XWNnDC
oL965PUQX2hR/OE03SETHJqrab+Ht+TVHnyAEnSLMk9q4fcEgFHin1HY8GNfvEHt
TQyonU9insTT7y4ATXkHVm7cQEnAcLhFBGFQPv5Gv/DoADmC0SZaCZ/Ky49RFBtS
T4CLicEgsrsjkD1dCpLiwN9WYiZa6Oz27wDeP6Kfw8sp10HlqGZw9gsBdMhaVRYr
dZ64SCJvMhL4kw0SLmN2dUsCOfdxDCxA0pFevV6CKFeNXZs5+LZbsCwXd9MkyUUq
tCZOH8qSMGwGCSqGSIb3DQEHATAdBglghkgBZQMEASoEECetQP00bXEWuD3vUMTa
VfaAQDhgyneOFFEV1XErm+4/luQWLOGFdJfqV/dLZIRtHIYKNXiOL2q/x7y5ICdR
pu2UGdhIUh+Sv17HZV+fKbiu5uU=
-----END CMS-----
`

// openSSLOAEPSHA512Fixture: -aes256 -recip cert.pem -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha512
var openSSLOAEPSHA512Fixture = `
-----BEGIN CMS-----
MIICIAYJKoZIhvcNAQcDoIICETCCAg0CAQAxggGYMIIBlAIBADBRMDkxEDAOBgNV
BAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBSZWNpcGll
bnQCFGZG/J6H/dmlsVMLWOSsx4xOheaTMDgGCSqGSIb3DQEBBzAroA0wCwYJYIZI
AWUDBAIDoRowGAYJKoZIhvcNAQEIMAsGCWCGSAFlAwQCAwSCAQBQ88XCaRyXnqXV
qQeomErlNbL8e8qaZewynvdKKXosHJhmCOmoRoetXY9D/7rzVNI4JzQi66vD/5Q9
8hzJApWuHE3uZ7c/ZPHIZFyA9BSUGPTFuAV9jpVvwEOq53Z84ydhuR2oLs0vvQA+
v5oQsD1b4s9vR2EbNlIO0Bfx88WHxazTMM+eUqilxIF1mm5W195qzBxHCNbvD2KA
/o4VCl3O9R0BpdAaO9LYG7wTbOCs9xEXaKyy5U2KTemST9Y2GscvvSZA8hLsAp1i
vJhN190Mlch3pNPSPFrfMTt7GLVYVT9ODxS2gqNVB5NERb6dEsamZhv+M3eH7wdw
Qru7f6iaMGwGCSqGSIb3DQEHATAdBglghkgBZQMEASoEED6x1zkoQ8n7OqcM3rOA
N1uAQBZAnXmvc1DHosqo5+G8y9+/a3mfkVOJa9H0XpfITV8z+TorWKPM7zxUB3xi
+rDQecsqrZjA/REP+ESWiwME8gw=
-----END CMS-----
`

// openSSLStreamedFixture: -aes128 -stream (with -in big.txt)
var openSSLStreamedFixture = `
-----BEGIN CMS-----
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
s0LoiToWtoTzAAAAAAAAAAAAAA==
-----END CMS-----
`

// openSSLAES192CBCFixture: -aes192
var openSSLAES192CBCFixture = `
-----BEGIN CMS-----
MIIB9QYJKoZIhvcNAQcDoIIB5jCCAeICAQAxggFtMIIBaQIBADBRMDkxEDAOBgNV
BAoMB0FjbWUgQ28xJTAjBgNVBAMMHFBLQ1M3IE9wZW5TU0wgVGVzdCBSZWNpcGll
bnQCFGZG/J6H/dmlsVMLWOSsx4xOheaTMA0GCSqGSIb3DQEBAQUABIIBACM7pMvs
uHF4gcfm1QkQsIwzZFeWB21j5wjCfrFYIUNRe/6h6yoWdACfNFW6i7OVJDUjPOzL
g23R86JAYWK/rvIF7hQ6dGXXS6JG/QlytaRSIDkyP6lFjwg+o21d/dEIzRD7VyKQ
AffDAE9sOdYBJTBpx45dh0L/VqD0XKi+RLdzGg2SSDwCL+67T3serUcjJBAFpEyQ
uSHernYr5jo6jVkIWxtBV1Gja2ZGEw3U/8EoSmm9gsPh39/Aqb8LJv0LVFb/Ho/Y
PkELYvx7PWzzt1p3ixOgvBrMBrdZXRkIUWtdZlmyx/ZQsA0Vgwd3GxCLsiPzA+jf
tRvYkAEiMf2nONEwbAYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBFgQQaK9LeRp+J00F
oQQE4XMZqYBA/Xea34Z9KdQNBG72iKic5Ddv5sF665cga4wN195Qk22O02tbD5//
1YSEAWGSyhTDZjKdFYpFOar3hWUectY4+w==
-----END CMS-----
`

// openSSLKeyIDFixture: -aes128 -keyid
var openSSLKeyIDFixture = `
-----BEGIN CMS-----
MIIBuAYJKoZIhvcNAQcDoIIBqTCCAaUCAQIxggEwMIIBLAIBAoAUky6s6t96U7SO
my09rWYUC0Xb/p4wDQYJKoZIhvcNAQEBBQAEggEAiPGOv0uEd1+JAEB2bNHMYgL0
YNguwDJ0tq33iKB0U9k0Zqm8ZAy/rbaHfsPOO6SRHjr0gdTaJbJUgnhhia4bazHU
TlqxVkG9c8k0YDBrHq7ETjqEK8geYs+chhuUa04VDJkEavj/1QwOAu88iPAJMqBO
JhS2rYy2WK2nbww/xm8zVJaykbj7+u4AVY+F+tHORkTnUhHh/P0Oyu1furvHRRNf
zEQDKA88XBi3TyS4Ocm74cmTvVhq5pkXarDAQfQHqKY1eHickUQCYkU/tqL19XKR
mEDqi8uKX8RlxKa1BHTZb6a9vvLz7yL2mIycPty1mLn/0qrG9ZyC35nkL2i6mjBs
BgkqhkiG9w0BBwEwHQYJYIZIAWUDBAECBBDzGetmmW3XNyQBwVKQT391gEDKtrfV
ORdlRD2rgStlpFvS3Qs7FOBe96Rt5jq2t38A+YqtKKy8rS14siMx5TjGSQwAd9Rl
z9TBw9ORkfYstVEg
-----END CMS-----
`

// openSSLAES128GCMFixture: -aes-128-gcm
var openSSLAES128GCMFixture = `
-----BEGIN CMS-----
MIIB+gYLKoZIhvcNAQkQARegggHpMIIB5QIBADGCAW0wggFpAgEAMFEwOTEQMA4G
A1UECgwHQWNtZSBDbzElMCMGA1UEAwwcUEtDUzcgT3BlblNTTCBUZXN0IFJlY2lw
aWVudAIUZkb8nof92aWxUwtY5KzHjE6F5pMwDQYJKoZIhvcNAQEBBQAEggEAm2F1
DyMpE5S64nlT+mujXJrJVIlRTenmjGni8lOmE+MOsXYV9LIU/iWFeWlbptu+d2R6
TyoAypXnaGxl329f22eaMZC+ISNwkP0AibVnQCxKJ//hZlJTFo3FftV0wLnCYLpW
ITkPjfeaTIW13ing5cMT/c9kNlspnXT6zuWoREImvyMGZIn5iyLDj3CoEdEIuLvw
PvLg/2X1xqNbU+esKm3baoRDRx61ZfFOhOEvWkl4fqR4pXanKOKPgAUMIy0i8VMS
Xx//3xl+Dpl8tfHDzdCg5OIN7OUU7EcgcmS8xxe2YDW+kbV7l0kiJAx2bG29NkDm
2HBP0tKnBaNjmJVwizBdBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEGMBEEDCyNxW+Y
UFVLuAr2YQIBEIAwUOIdwCXmTUtwFU7eJP3YRzs20OggAJZdrBZzpUSWwFwbsRtQ
DVgoKjzoqMS3refTBBBrjZ+WOgYBv24CD9kJZNLP
-----END CMS-----
`

func TestDecryptOpenSSL(t *testing.T) {
	recipient := UnmarshalTestFixture(openSSLRecipientFixture)
	if recipient.Certificate == nil || recipient.PrivateKey == nil {
		t.Fatal("failed parsing the recipient fixture")
	}

	message := []byte(openSSLTestMessage)
	streamed := bytes.Repeat([]byte{'A'}, 2000)

	tests := []struct {
		name     string
		fixture  string
		want     []byte
		parseErr bool
		wantErr  error
	}{
		{name: "DES-CBC", fixture: openSSLDESCBCFixture, want: message},
		{name: "DES-EDE3-CBC", fixture: openSSLDESEDE3CBCFixture, want: message},
		{name: "AES-128-CBC", fixture: openSSLAES128CBCFixture, want: message},
		{name: "AES-256-CBC", fixture: openSSLAES256CBCFixture, want: message},
		{name: "RSA-OAEP SHA-384", fixture: openSSLOAEPSHA384Fixture, want: message},
		{name: "RSA-OAEP SHA-512", fixture: openSSLOAEPSHA512Fixture, want: message},
		{name: "streamed BER", fixture: openSSLStreamedFixture, want: streamed},
		{name: "AES-192-CBC", fixture: openSSLAES192CBCFixture, wantErr: ErrUnsupportedAlgorithm},
		{name: "subject key identifier recipient", fixture: openSSLKeyIDFixture, parseErr: true},
		{name: "AES-128-GCM", fixture: openSSLAES128GCMFixture, parseErr: true, wantErr: ErrUnsupportedContentType},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			block, _ := pem.Decode([]byte(tt.fixture))
			if block == nil {
				t.Fatal("failed decoding the fixture")
			}

			p7, err := Parse(block.Bytes)
			if tt.parseErr {
				// recipients identified by subject key identifier and
				// AuthEnvelopedData (used for AES-GCM) are not supported
				if err == nil {
					t.Fatal("expected a parse error")
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Fatalf("expected error %v, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			got, err := p7.Decrypt(recipient.Certificate, recipient.PrivateKey)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("expected error %v, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("expected %q, got %q", tt.want, got)
			}
		})
	}
}
