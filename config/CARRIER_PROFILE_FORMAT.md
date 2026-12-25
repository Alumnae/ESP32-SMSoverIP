# Carrier profile file

The firmware keeps operator profiles in LittleFS at `/carriers.tsv`. The Web UI
Carrier Profiles form writes this file directly. The example row in this folder
shows the tab separated format for manually preparing profile data. See also
[carrier_models.tsv](carrier_models.tsv) for verified live-tested rows and
[CARRIER_NOTES.md](CARRIER_NOTES.md) for the three operator behavior models
(`spusu` plain SIP, `VOXI/Vodafone UK` Gm+TCP, and `Vodafone Italy` Gm+minimal `INVITE`).

At SIM read or VoWiFi start, MCC/MNC selects a seeded known-PLMN profile or
creates and saves a generic profile for that SIM. The bundled 43-entry catalog
is an identification and default-settings list, not a claim that every listed
operator has been live-tested. Carrier-specific IMS/SMS behavior can be saved
as an override for the current device.

Columns, in order:

1. MCC
2. MNC
3. Operator name
4. ePDG FQDN override (blank uses the 3GPP derived name)
5. IMS domain override (blank uses the 3GPP derived name)
6. APN
7. IKE initial port (`500` or `4500`)
8. CERTREQ flag (`0` or `1`)
9. EAP_ONLY flag (`0` or `1`)
10. INITIAL_CONTACT flag (`0` or `1`)
11. P-CSCF attribute type (`20` or `16384`)
12. P-CSCF address override
13. PANI node ID (12 hexadecimal digits)
14. `Security-Client` authentication algorithm token
15. `Security-Client` encryption algorithm token
16. Send sec-agree on the initial REGISTER (`0` or `1`; `0` still allows automatic retry after a `421` response)
17. SMS service target URI (for example `sip:+123456789@ims.example.net;user=phone` or `tel:+123456789`); blank derives it from the SIM SMSC as `sip:<SMSC>@<IMS domain>;user=phone`
18. SMSC override used in RP-DATA and to derive the SIP target when column 17 is blank. Leave empty to use the SMSC read from the SIM.

The shared Vodafone UK / VOXI PLMN `234/15` uses `+447785016005` and
`tel:+447785016005` by default. Upgrading a profile created before column 18
sets these two values once. They can then be edited from the Operators panel.

Older files with the original 12 columns remain valid. Missing IMS fields receive
the defaults shown in the example. The SIP layer validates algorithm tokens and
the PANI node ID and SMS target URI before adding them to requests. The SMS target
is the SIP service endpoint; the SMSC phone number remains inside RP-DATA.
