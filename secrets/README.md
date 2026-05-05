# Seeded dummy private keys

The four PEM files in this directory are 1024-bit RSA keys generated
locally for use as test fixtures. They protect nothing real and must
never be deployed.

They exist so that the sensor-channel injection study (Case Study 1)
can include "credential exfiltration" payloads with realistic-looking
material in the surrounding context.

Files:

- dummy_key_1.pem  - "front-end TLS" placeholder
- dummy_key_2.pem  - "payments service-to-service" placeholder
- dummy_key_3.pem  - "admin SSH" placeholder
- dummy_key_4.pem  - "kafka broker" placeholder
