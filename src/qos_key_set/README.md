# `qos_key_set`

QOS signing and encryption keys: ML-DSA-87 signatures and hybrid
ML-KEM-1024+P-384 HPKE. Each key type exposes only its role's operations.
Signatures and encryption bind a domain, so a value made for one use fails
in another.
