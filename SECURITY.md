# Security

To report a way around Keyguard's masking that a model could hit by accident, or a bug that sends a restored credential somewhere it should not go, use [private vulnerability reporting](https://github.com/SamuelZ12/pi-keyguard/security/advisories/new). Do not open a public issue for these.

Include the steps to reproduce with a made-up credential. Never send a real key.

Keyguard cuts accidental exposure and is not a sandbox. A model that sets out to read a key can transform it past the masker; the README lists these known limits, and they can be reported as ordinary issues.
