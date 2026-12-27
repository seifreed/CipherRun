// JSON Schema for CipherRun output
// Validates and provides schema for structured output

use serde_json::{Value, json};

mod model;
mod validation;

pub use model::ValidationResult;

/// JSON Schema for CipherRun scan results
pub struct CipherRunSchema;

impl CipherRunSchema {
    /// Get the complete JSON schema for scan results
    pub fn get_schema() -> Value {
        let mut schema = Self::base_schema();
        // Each chain served for another key type has the certificate_chain
        // fields plus its key type.
        let mut chain = schema["properties"]["certificate_chain"].clone();
        chain["type"] = json!("object");
        chain["description"] = json!(
            "A certificate chain the server serves for another key type, analysed like certificate_chain"
        );
        chain["required"] = json!(["key_type", "chain", "validation"]);
        chain["properties"]["key_type"] = json!({
            "type": "string",
            "enum": ["RSA", "ECDSA", "EdDSA"],
            "description": "Key type of the leaf"
        });
        schema["properties"]["additional_certificate_chains"] = json!({
            "type": "array",
            "description": "Chains the server serves for its other key types (an RSA chain beside an ECDSA certificate_chain, SSL Labs certChains); omitted when it serves one key type. Ratings, findings, compliance and policies judge each",
            "items": chain
        });
        schema["properties"]["unprobed_certificate_key_types"] = json!({
            "type": "array",
            "description": "Key types whose certificate probe failed (reset, silence, no connection) or got a chain that does not parse: the server may serve a chain for them that the scan did not see, so scan comparisons do not read its absence as a chain added or no longer served; omitted when every probe ran. A multi-IP aggregate leaves it to each address",
            "items": {"type": "string", "enum": ["RSA", "ECDSA", "EdDSA"]}
        });
        schema
    }

    fn base_schema() -> Value {
        json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "title": "CipherRun Scan Results",
            "description": "Complete TLS/SSL security scan results from CipherRun",
            "type": "object",
            "required": ["schema_version", "scanner_version", "ruleset_version", "data_version", "target", "scan_time_ms", "protocols", "ciphers", "vulnerabilities"],
            "properties": {
                "schema_version": {
                    "type": "string",
                    "const": crate::scanner::results::OUTPUT_SCHEMA_VERSION,
                    "description": "CipherRun JSON schema version"
                },
                "scanner_version": {
                    "type": "string",
                    "description": "CipherRun package version"
                },
                "ruleset_version": {
                    "type": "string",
                    "description": "Bundled ruleset version"
                },
                "data_version": {
                    "type": "string",
                    "description": "Bundled scanner data version"
                },
                "target": {
                    "type": "string",
                    "description": "Target scanned"
                },
                "scanned_ip": {
                    "type": "string",
                    "description": "Address a single-address scan connected to (--ip, --first-ip-only, or a host resolving to one address); absent for multi-IP scans (see scanned_ips) and behind a socks5h:// proxy without --ip"
                },
                "scan_time_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total scan time in milliseconds"
                },
                "pre_handshake_used": {
                    "type": "boolean",
                    "description": "True when --pre-handshake fast mode took the certificate from a ClientHello/ServerHello exchange instead of a full handshake"
                },
                "scanned_ips": {
                    "type": "array",
                    "description": "Per-address results of a multi-IP scan, each a complete scan result; empty for a single-address scan",
                    "items": {
                        "type": "object",
                        "required": ["ip", "results", "error"],
                        "properties": {
                            "ip": { "type": "string" },
                            "results": { "$ref": "#" },
                            "error": { "type": ["string", "null"], "description": "Why the scan of this address failed; null on success" }
                        }
                    }
                },
                "sni_used": {
                    "type": ["string", "null"],
                    "description": "Server name sent in the ClientHello; null when no SNI was sent"
                },
                "starttls_protocol": {
                    "type": "string",
                    "enum": ["smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "xmpp-server", "postgres", "mysql", "irc", "nntp", "sieve", "lmtp", "telnet", "rdp"],
                    "description": "Plaintext negotiation performed before TLS, by its -t name (rdp also for a target on port 3389); absent when the scan spoke TLS directly"
                },
                "sni_generation_method": {
                    "description": "How sni_used was chosen: Hostname (the target name), ReversePTR (PTR record of an IP target), Random, or {\"Custom\": name} for --sni-name",
                    "oneOf": [
                        { "type": "null" },
                        { "type": "string", "enum": ["Hostname", "ReversePTR", "Random"] },
                        {
                            "type": "object",
                            "required": ["Custom"],
                            "properties": { "Custom": { "type": "string" } }
                        }
                    ]
                },
                "probe_status": Self::get_probe_status_schema(),
                "inconsistencies": Self::get_inconsistencies_schema(),
                "scan_warnings": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Scan-level warnings: a phase that could not complete (with its error), a cipher list left incomplete by failed probes, addresses skipped as unreachable; absent when there are none"
                },
                "failed_phases": {
                    "type": "array",
                    "description": "Scan phases that could not complete and leave these results incomplete (the CLI exits 1 for them; scan_warnings also names each one); absent when every phase completed. A phase that failed on one address of a multi-IP scan or on one MX host is listed in that address's or host's own results",
                    "items": {
                        "type": "object",
                        "required": ["phase", "error"],
                        "properties": {
                            "phase": { "type": "string", "description": "The phase, as its progress stage names it" },
                            "error": { "type": "string", "description": "Why it could not complete" }
                        }
                    }
                },
                "protocols": {
                    "type": "array",
                    "description": "Supported TLS/SSL protocols",
                    "items": {
                        "type": "object",
                        "required": ["protocol", "supported", "inconclusive", "preferred", "ciphers_count"],
                        "properties": {
                            "protocol": {
                                "type": "string",
                                "enum": ["SSLv2", "SSLv3", "TLS10", "TLS11", "TLS12", "TLS13", "QUIC"]
                            },
                            "supported": { "type": "boolean" },
                            "inconclusive": { "type": "boolean" },
                            "preferred": { "type": "boolean" },
                            "ciphers_count": { "type": "integer", "minimum": 0 },
                            "handshake_time_ms": { "type": ["integer", "null"], "minimum": 0 },
                            "heartbeat_enabled": { "type": ["boolean", "null"] },
                            "session_resumption_caching": { "type": ["boolean", "null"] },
                            "session_resumption_tickets": { "type": ["boolean", "null"] },
                            "secure_renegotiation": { "type": ["boolean", "null"] }
                        }
                    }
                },
                "ciphers": {
                    "type": "object",
                    "description": "Cipher suites per protocol",
                    "patternProperties": {
                        "^.*$": {
                            "type": "object",
                            "properties": {
                                "supported_ciphers": {
                                    "type": "array",
                                    "items": Self::get_cipher_suite_schema()
                                },
                                "protocol": {
                                    "type": "string",
                                    "enum": ["SSLv2", "SSLv3", "TLS10", "TLS11", "TLS12", "TLS13", "QUIC"]
                                },
                                "server_preference": {
                                    "type": "array",
                                    "description": "Hexcodes of the supported suites in the server's preference order; empty when the order is not server-chosen",
                                    "items": { "type": "string" }
                                },
                                "preferred_cipher": {
                                    "description": "Suite the server picks first; null when not determined",
                                    "oneOf": [{ "type": "null" }, Self::get_cipher_suite_schema()]
                                },
                                "avg_handshake_time_ms": {
                                    "type": ["integer", "null"],
                                    "minimum": 0,
                                    "description": "Mean handshake time of the accepted cipher probes"
                                },
                                "counts": {
                                    "type": "object",
                                    "properties": {
                                        "total": { "type": "integer" },
                                        "forward_secrecy": { "type": "integer" },
                                        "aead": { "type": "integer" },
                                        "high_strength": { "type": "integer" },
                                        "medium_strength": { "type": "integer" },
                                        "low_strength": { "type": "integer" },
                                        "export_ciphers": { "type": "integer" },
                                        "null_ciphers": { "type": "integer" }
                                    }
                                },
                                "server_ordered": {
                                    "type": "boolean",
                                    "description": "True only when the server picks suites by its own order (cipher_order is server)."
                                },
                                "cipher_order": {
                                    "type": "string",
                                    "enum": ["server", "client", "undetermined"],
                                    "description": "Who picks the cipher suite: server (own order), client (always the client's first offered suite) or undetermined (the order probes disagreed or failed; SSL Labs reports such a preference as null). Absent in output written before this field existed."
                                },
                                "failed_probes": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "description": "Cipher probes that ended in an error (connection or STARTTLS failure, timeout, server rate limiting) instead of an accept or a rejection. Non-zero means supported_ciphers may be incomplete; with an empty supported_ciphers the protocol was not enumerated."
                                }
                            }
                        }
                    }
                },
                "certificate_chain": {
                    "type": ["object", "null"],
                    "description": "Certificate chain information",
                    "properties": {
                        "chain": {
                            "type": "object",
                            "properties": {
                                "certificates": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "subject": { "type": "string" },
                                            "issuer": { "type": "string" },
                                            "serial_number": { "type": "string" },
                                            "not_before": { "type": "string" },
                                            "not_after": { "type": "string" },
                                            "expiry_countdown": { "type": ["string", "null"] },
                                            "signature_algorithm": { "type": "string" },
                                            "public_key_algorithm": { "type": "string" },
                                            "public_key_size": { "type": ["integer", "null"], "minimum": 0 },
                                            "rsa_exponent": { "type": ["string", "null"] },
                                            "san": { "type": "array", "items": { "type": "string" } },
                                            "is_ca": { "type": "boolean" },
                                            "key_usage": { "type": "array", "items": { "type": "string" } },
                                            "extended_key_usage": { "type": "array", "items": { "type": "string" } },
                                            "extended_validation": { "type": "boolean" },
                                            "ev_oids": { "type": "array", "items": { "type": "string" } },
                                            "pin_sha256": { "type": ["string", "null"] },
                                            "fingerprint_sha256": { "type": ["string", "null"] },
                                            "debian_weak_key": { "type": ["boolean", "null"] },
                                            "aia_url": { "type": ["string", "null"] },
                                            "certificate_transparency": { "type": ["string", "null"] },
                                            "der_bytes": {
                                                "type": "array",
                                                "description": "DER encoding of the certificate",
                                                "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                                            }
                                        }
                                    }
                                },
                                "chain_length": { "type": "integer", "minimum": 0 },
                                "chain_size_bytes": { "type": "integer", "minimum": 0 }
                            }
                        },
                        "validation": {
                            "type": "object",
                            "properties": {
                                "valid": { "type": "boolean" },
                                "not_expired": { "type": "boolean" },
                                "hostname_match": { "type": "boolean" },
                                "trust_chain_valid": { "type": "boolean" },
                                "signature_valid": { "type": "boolean" },
                                "trusted_ca": { "type": ["string", "null"] },
                                "issues": {
                                    "type": "array",
                                    "description": "Certificate validation problems found in the leaf and chain",
                                    "items": {
                                        "type": "object",
                                        "required": ["severity", "issue_type", "description"],
                                        "properties": {
                                            "severity": { "type": "string", "enum": ["Critical", "High", "Medium", "Low", "Info"] },
                                            "issue_type": {
                                                "type": "string",
                                                "enum": ["Expired", "NotYetValid", "HostnameMismatch", "SelfSigned", "UntrustedCA", "ChainIncomplete", "WeakSignature", "ShortKeyLength", "InsecureRsaExponent", "ExpiringSoon", "MissingExtension", "InvalidDate", "ChainOrder", "ValidityTooLong", "MustStapleNotStapled", "UnsupportedKeyAlgorithm"]
                                            },
                                            "description": { "type": "string" }
                                        }
                                    }
                                },
                                "platform_trust": {
                                    "type": ["object", "null"],
                                    "properties": {
                                        "platform_status": {
                                            "type": "object",
                                            "patternProperties": {
                                                "^.*$": {
                                                    "type": "object",
                                                    "properties": {
                                                        "platform": { "type": "string" },
                                                        "trusted": { "type": "boolean" },
                                                        "trusted_root": { "type": ["string", "null"] },
                                                        "message": { "type": "string" },
                                                        "details": {
                                                            "type": "object",
                                                            "properties": {
                                                                "chain_verified": { "type": "boolean" },
                                                                "root_in_store": { "type": "boolean" },
                                                                "signatures_valid": { "type": "boolean" },
                                                                "trust_anchor": { "type": ["string", "null"] }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        },
                                        "overall_trusted": { "type": "boolean" },
                                        "trusted_count": { "type": "integer", "minimum": 0 },
                                        "total_platforms": { "type": "integer", "minimum": 0 },
                                        "per_certificate": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "subject": { "type": "string" },
                                                    "issuer": { "type": "string" },
                                                    "role": {
                                                        "type": "string",
                                                        "enum": ["Leaf", "Intermediate", "Root"]
                                                    },
                                                    "in_trust_stores": { "type": "boolean" },
                                                    "platforms": {
                                                        "type": "array",
                                                        "items": {
                                                            "type": "string",
                                                            "enum": ["Mozilla", "Apple", "Android", "Java", "Windows"]
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "revocation": {
                            "type": ["object", "null"],
                            "properties": {
                                "status": {
                                    "type": "string",
                                    "enum": ["Good", "Revoked", "Unknown", "Error", "NotChecked"]
                                },
                                "method": {
                                    "type": "string",
                                    "enum": ["OCSP", "CRL", "OCSPStapling", "None"]
                                },
                                "details": { "type": "string" },
                                "ocsp_stapling": { "type": "boolean" },
                                "ocsp_stapling_details": {
                                    "type": ["object", "null"],
                                    "properties": {
                                        "stapling_supported": { "type": "boolean" },
                                        "stapled_response_present": { "type": "boolean" },
                                        "stapled_response_valid": { "type": ["boolean", "null"] },
                                        "details": { "type": "string" }
                                    }
                                },
                                "must_staple": { "type": "boolean" }
                            }
                        },
                        "sct_delivery": {
                            "type": "object",
                            "description": "Signed Certificate Timestamps of the leaf per RFC 6962 delivery channel; the leaf's certificate_transparency is \"Yes (...)\" when any channel delivers one. A channel is null when it could not be checked (neither the TLS 1.2 probe nor the OpenSSL handshake used for TLS 1.3-only servers got an answer); omitted when not measured",
                            "properties": {
                                "embedded": Self::sct_source_schema("object", "SCTs embedded in the leaf certificate"),
                                "tls_extension": Self::sct_source_schema(["object", "null"], "SCTs in the signed_certificate_timestamp extension (TLS 1.2 ServerHello or TLS 1.3 leaf CertificateEntry)"),
                                "ocsp_response": Self::sct_source_schema(["object", "null"], "SCTs in the stapled OCSP response (count 0 when nothing was stapled)")
                            }
                        }
                    }
                },
                "fingerprints": {
                    "type": ["object", "null"],
                    "description": "TLS fingerprinting data",
                    "properties": {
                        "ja3_fingerprint": { "type": ["object", "null"] },
                        "ja3_match": { "type": ["object", "null"] },
                        "ja3s_fingerprint": { "type": ["object", "null"] },
                        "ja3s_match": { "type": ["object", "null"] },
                        "jarm_fingerprint": { "type": ["object", "null"] },
                        "client_hello_raw": { "type": ["array", "null"], "items": { "type": "integer", "minimum": 0, "maximum": 255 } },
                        "server_hello_raw": { "type": ["array", "null"], "items": { "type": "integer", "minimum": 0, "maximum": 255 } }
                    }
                },
                "advanced": {
                    "type": ["object", "null"],
                    "description": "Optional advanced analysis data",
                    "properties": {
                        "intolerance": { "type": ["object", "null"] },
                        "alpn_result": { "type": ["object", "null"] },
                        "signature_algorithms": { "type": ["object", "null"] },
                        "key_exchange_groups": { "type": ["object", "null"] },
                        "client_simulations": {
                            "type": ["array", "null"],
                            "items": {
                                "type": "object",
                                "properties": {
                                    "client_name": { "type": "string" },
                                    "client_id": { "type": "string" },
                                    "success": { "type": "boolean" },
                                    "protocol": { "type": ["string", "null"] },
                                    "cipher": { "type": ["string", "null"] },
                                    "error": { "type": ["string", "null"] },
                                    "handshake_time_ms": { "type": ["integer", "null"], "minimum": 0 },
                                    "alpn": { "type": ["string", "null"] },
                                    "key_exchange": { "type": ["string", "null"] },
                                    "forward_secrecy": { "type": "boolean" },
                                    "certificate_type": { "type": ["string", "null"] },
                                    "inconclusive": { "type": "boolean" },
                                    "client_certificate_required": {
                                        "type": "boolean",
                                        "description": "The server answered this client but refuses to finish a handshake without a client certificate (client_cas.client_auth required); omitted when false"
                                    }
                                }
                            }
                        },
                        "client_cas": {
                            "type": ["object", "null"],
                            "properties": {
                                "cas": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "distinguished_name": { "type": "string" },
                                            "organization": { "type": ["string", "null"] },
                                            "common_name": { "type": ["string", "null"] }
                                        }
                                    }
                                },
                                "inconclusive": { "type": "boolean" },
                                "requires_client_auth": {
                                    "type": "boolean",
                                    "description": "The server sent a CertificateRequest (asks for a client certificate, required or not)"
                                },
                                "client_auth": {
                                    "type": "string",
                                    "enum": ["none", "optional", "required"],
                                    "description": "testssl.sh clientAuth: none (no request), optional (a handshake without a certificate completes), required (it is refused with a fatal alert). Omitted when no probe completed or the server asked but the probe could not tell"
                                }
                            }
                        },
                        "cdn_detection": { "type": ["object", "null"] },
                        "load_balancer_info": { "type": ["object", "null"] },
                        "pqc_readiness": {
                            "type": ["object", "null"],
                            "properties": {
                                "score": { "type": "integer", "minimum": 0, "maximum": 100 },
                                "level": { "type": "string", "enum": ["None", "Partial", "Hybrid", "Full"] },
                                "pq_safe_groups": { "type": "array", "items": { "type": "string" } },
                                "quantum_vulnerable_only": { "type": "boolean" },
                                "hndl_risk": { "type": "boolean", "description": "Harvest-now-decrypt-later risk: no post-quantum key exchange is offered" },
                                "recommendations": { "type": "array", "items": { "type": "string" } },
                                "migration_roadmap": {
                                    "type": ["object", "null"],
                                    "description": "Prioritised PQC migration plan derived from the scan (legacy protocols, key exchange groups, TLS 1.3, certificate key); present whenever PQC readiness was assessed",
                                    "properties": {
                                        "target": { "type": "string" },
                                        "steps": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "severity": { "enum": ["Critical", "High", "Medium", "Low"] },
                                                    "phase": { "type": "integer", "minimum": 1, "maximum": 4 },
                                                    "title": { "type": "string" },
                                                    "action": { "type": "string" },
                                                    "timeline": { "type": "string" }
                                                },
                                                "required": ["severity", "phase", "title", "action", "timeline"]
                                            }
                                        }
                                    },
                                    "required": ["target", "steps"]
                                },
                                "dnssec": {
                                    "type": ["object", "null"],
                                    "description": "DNSSEC posture of the zone containing the hostname (zone apex found via SOA). Every standardised DNSSEC algorithm is quantum-vulnerable; there is no standardised post-quantum DNSSEC algorithm yet",
                                    "properties": {
                                        "hostname": { "type": "string" },
                                        "zone": { "type": ["string", "null"] },
                                        "status": { "enum": ["signed", "unsigned", "dnskey_without_ds", "ds_without_dnskey", "inconclusive", "not_applicable"] },
                                        "validation": { "enum": ["secure", "insecure", "bogus", "indeterminate", "not_performed"] },
                                        "ds_records": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "key_tag": { "type": "integer", "minimum": 0 },
                                                    "algorithm": { "type": "integer", "minimum": 0 },
                                                    "digest_type": { "type": "integer", "minimum": 0 },
                                                    "digest_name": { "type": "string" }
                                                }
                                            }
                                        },
                                        "dnskeys": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "key_tag": { "type": ["integer", "null"], "minimum": 0 },
                                                    "flags": { "type": "integer", "minimum": 0 },
                                                    "role": { "enum": ["ksk", "zsk"] },
                                                    "algorithm": { "type": "integer", "minimum": 0 },
                                                    "key_size_bits": { "type": ["integer", "null"], "minimum": 0 }
                                                }
                                            }
                                        },
                                        "algorithms": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "number": { "type": "integer", "minimum": 0 },
                                                    "name": { "type": "string" },
                                                    "classical_strength": { "enum": ["recommended", "acceptable", "weak", "unknown"] },
                                                    "quantum_vulnerable": { "type": ["boolean", "null"] }
                                                }
                                            }
                                        },
                                        "quantum_vulnerable": { "type": ["boolean", "null"] },
                                        "legacy_sha1": { "type": "boolean" },
                                        "findings": { "type": "array", "items": { "type": "string" } },
                                        "error": { "type": ["string", "null"] }
                                    }
                                },
                                "client_hello_tolerance": {
                                    "type": ["object", "null"],
                                    "description": "Large post-quantum ClientHello tolerance: a classical baseline, an X25519MLKEM768 ClientHello padded past one TCP segment in one TLS record, and the same message split across two records. A multi-IP scan merges every address conservatively (any intolerant address makes the result intolerant) and lists each address in `addresses`",
                                    "properties": {
                                        "verdict": { "enum": ["tolerant", "intolerant", "fragmentation_intolerant", "inconclusive"] },
                                        "details": { "type": "string" },
                                        "address": { "type": "string", "description": "Address the probes were sent to (ip:port); absent in a merged result" },
                                        "addresses": {
                                            "type": "array",
                                            "description": "Per-address results sorted by address, present when several addresses were probed; each has the fields of a single-address result",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "address": { "type": "string" },
                                                    "verdict": { "enum": ["tolerant", "intolerant", "fragmentation_intolerant", "inconclusive"] },
                                                    "details": { "type": "string" },
                                                    "probes": { "type": "array", "items": { "type": "object" } }
                                                }
                                            }
                                        },
                                        "probes": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "kind": { "enum": ["baseline", "large_single_record", "large_fragmented"] },
                                                    "outcome": { "enum": ["server_hello", "hello_retry_request", "alert", "timeout", "connection_reset", "connection_closed", "unexpected_response", "not_sent"] },
                                                    "client_hello_bytes": { "type": "integer", "minimum": 0 },
                                                    "records": { "type": "integer", "minimum": 0 },
                                                    "alert": { "type": ["string", "null"] },
                                                    "selected_group": { "type": ["string", "null"] },
                                                    "detail": { "type": ["string", "null"] }
                                                }
                                            }
                                        }
                                    }
                                },
                                "negotiated_group": {
                                    "type": ["object", "null"],
                                    "description": "Group the server selects when one ClientHello offers a modern client's groups in preference order (profile openssl-3.5-default: X25519MLKEM768, x25519, secp256r1, x448, secp384r1, secp521r1, ffdhe2048, ffdhe3072 with X25519MLKEM768 and x25519 key shares), unlike key_exchange_groups which offers each group alone",
                                    "properties": {
                                        "client_profile": { "type": "string" },
                                        "client_profile_description": { "type": "string" },
                                        "outcome": { "enum": ["server_hello", "hello_retry_request", "alert", "timeout", "connection_reset", "connection_closed", "unexpected_response", "not_sent"] },
                                        "negotiated_group": { "type": ["string", "null"], "description": "Group from the TLS 1.3 ServerHello key_share or HelloRetryRequest, or for TLS 1.2 from the ServerKeyExchange (ECDHE named curve, ffdheN for an RFC 7919 prime, else 'DHE p=N bits'); null for RSA key transport or no reply. In a merged multi-IP result, the group of the least post-quantum address" },
                                        "post_quantum": { "type": ["boolean", "null"], "description": "Always false for TLS 1.2; in a merged result false when any address negotiates a classical group" },
                                        "hello_retry": { "type": "boolean" },
                                        "detail": { "type": ["string", "null"] },
                                        "via": { "enum": ["key_share", "hello_retry_request", "server_key_exchange", null], "description": "Message the group was read from" },
                                        "address": { "type": "string", "description": "Address probed (ip:port); absent in a merged result" },
                                        "addresses": {
                                            "type": "array",
                                            "description": "Per-address results sorted by address, present when several addresses were probed; each has the fields of a single-address result",
                                            "items": { "type": "object" }
                                        },
                                        "classical_addresses": { "type": "array", "items": { "type": "string" }, "description": "Addresses of a merged result that negotiate a classical group" }
                                    }
                                },
                                "server_group_preference": {
                                    "type": ["object", "null"],
                                    "description": "Whether the server still selects a post-quantum hybrid for a client that lists a classical group first and sends a key share for it only: x25519 before X25519MLKEM768 (profile classical-first), or, for a server that group enumeration found does not accept x25519, the first of P-256, P-384, P-521 and x448 it accepts before SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024 (profiles classical-first-secp256r1, -secp384r1, -secp521r1, -x448). insists_on_pq: HelloRetryRequest asking for a hybrid; follows_client: the classical group listed first although the server accepts an offered hybrid; classical_only: classical in both probes; not_applicable: TLS 1.2 reply; inconclusive: no group read, hybrid support unknown, or a HelloRetryRequest from a server that rejects x25519 and accepts none of those classical groups. In a merged multi-IP result the least post-quantum verdict wins",
                                    "properties": {
                                        "verdict": { "enum": ["insists_on_pq", "follows_client", "classical_only", "not_applicable", "inconclusive"] },
                                        "detail": { "type": "string" },
                                        "probe": { "type": "object", "description": "The classical-first probe (client_profile names the profile used), with the fields of negotiated_group" },
                                        "addresses": { "type": "array", "description": "Per-address results sorted by address when several addresses were probed", "items": { "type": "object" } },
                                        "follows_client_addresses": { "type": "array", "items": { "type": "string" }, "description": "Addresses of a merged result that follow the client" }
                                    }
                                },
                                "chain_size_projection": {
                                    "type": ["object", "null"],
                                    "description": "Projected TLS authentication size if every classical key and signature in the served chain were replaced by ML-DSA (FIPS 204) at the matching NIST category",
                                    "properties": {
                                        "certificates": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "subject": { "type": "string" },
                                                    "current_key": { "type": "string" },
                                                    "projected_key": { "enum": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] },
                                                    "projected_signature": { "enum": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] },
                                                    "level_assumed": { "type": "boolean" },
                                                    "already_pqc": { "type": "boolean" },
                                                    "current_der_bytes": { "type": "integer", "minimum": 0 },
                                                    "projected_der_bytes": { "type": "integer", "minimum": 0 }
                                                }
                                            }
                                        },
                                        "current_chain_bytes": { "type": "integer", "minimum": 0 },
                                        "projected_chain_bytes": { "type": "integer", "minimum": 0 },
                                        "chain_increase_percent": { "type": "number" },
                                        "current_certificate_verify_signature_bytes": { "type": ["integer", "null"], "minimum": 0 },
                                        "projected_certificate_verify_signature_bytes": { "type": "integer", "minimum": 0 },
                                        "current_auth_bytes": { "type": "integer", "minimum": 0, "description": "TLS 1.3 Certificate + CertificateVerify handshake message bytes" },
                                        "projected_auth_bytes": { "type": "integer", "minimum": 0 },
                                        "auth_increase_percent": { "type": "number" },
                                        "leaf_already_pqc": { "type": "boolean" },
                                        "thresholds": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "name": { "type": "string" },
                                                    "limit_bytes": { "type": "integer", "minimum": 0 },
                                                    "reference": { "type": "string" },
                                                    "current_exceeds": { "type": "boolean" },
                                                    "projected_exceeds": { "type": "boolean" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "host_discovery": {
                    "type": "object",
                    "description": "Sibling hosts of the target's registrable domain with a quick post-quantum key exchange check (--discover-hosts); omitted when not requested",
                    "required": ["domain", "limit", "port", "candidates", "unresolved", "blocked_private", "truncated", "sources", "hosts"],
                    "properties": {
                        "domain": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1 },
                        "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "candidates": { "type": "integer", "minimum": 0 },
                        "unresolved": { "type": "integer", "minimum": 0 },
                        "blocked_private": { "type": "integer", "minimum": 0 },
                        "truncated": { "type": "boolean" },
                        "sources": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["source", "outcome", "names_found"],
                                "properties": {
                                    "source": { "type": "string", "enum": ["certificate_transparency", "mx", "certificate_san"] },
                                    "outcome": { "type": "string", "enum": ["ok", "unavailable"] },
                                    "names_found": { "type": "integer", "minimum": 0 },
                                    "error_code": { "type": ["string", "null"] }
                                }
                            }
                        },
                        "ct_providers": {
                            "type": "array",
                            "description": "Per-service status of the certificate_transparency source (crt.sh and Cert Spotter are queried together and merged)",
                            "items": {
                                "type": "object",
                                "required": ["provider", "outcome", "names_found"],
                                "properties": {
                                    "provider": { "type": "string", "enum": ["crtsh", "certspotter"] },
                                    "outcome": { "type": "string", "enum": ["ok", "unavailable"] },
                                    "names_found": { "type": "integer", "minimum": 0 },
                                    "error_code": { "type": ["string", "null"] }
                                }
                            }
                        },
                        "hosts": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["hostname", "ip", "sources", "pqc"],
                                "properties": {
                                    "hostname": { "type": "string" },
                                    "ip": { "type": "string" },
                                    "sources": {
                                        "type": "array",
                                        "items": { "type": "string", "enum": ["certificate_transparency", "mx", "certificate_san"] }
                                    },
                                    "pqc": { "type": "string", "enum": ["hybrid", "classical", "unreachable", "unknown", "error"] },
                                    "negotiated_group": { "type": ["string", "null"] },
                                    "error": { "type": ["string", "null"], "description": "Why the host could not be probed when pqc is error (escaped text); null otherwise" }
                                }
                            }
                        }
                    }
                },
                "mail_security": Self::get_mail_security_schema(),
                "ech": Self::get_ech_schema(),
                "delegated_credential": Self::get_delegated_credential_schema(),
                "dh_group": {
                    "type": "object",
                    "description": "Size of the server's finite-field DH group, read from the prime it sends to a DHE-only offer; measured when the cipher scan accepted a DHE suite (smallest across probed addresses, IPs or MX hosts), omitted otherwise. Below 1024 bits grades F, below 2048 caps at B (SSL Labs); undetermined adds a rating warning",
                    "required": ["status"],
                    "properties": {
                        "status": { "type": "string", "enum": ["measured", "undetermined"] },
                        "bits": { "type": "integer", "minimum": 0 },
                        "reason": { "type": "string" }
                    }
                },
                "vulnerabilities": {
                    "type": "array",
                    "description": "Detected vulnerabilities",
                    "items": Self::get_vulnerability_schema()
                },
                "rating": {
                    "type": ["object", "null"],
                    "description": "SSL Labs style rating",
                    "properties": {
                        "ssl_rating": {
                            "type": ["object", "null"],
                            "properties": {
                                "grade": {
                                    "type": "string",
                                    "enum": ["A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M", "Unverified"]
                                },
                                "score": { "type": "integer", "minimum": 0, "maximum": 100 },
                                "certificate_score": { "type": "integer", "minimum": 0, "maximum": 100 },
                                "protocol_score": { "type": "integer", "minimum": 0, "maximum": 100 },
                                "key_exchange_score": { "type": "integer", "minimum": 0, "maximum": 100 },
                                "cipher_strength_score": { "type": "integer", "minimum": 0, "maximum": 100 },
                                "warnings": {
                                    "type": "array",
                                    "items": { "type": "string" }
                                }
                            }
                        }
                    }
                },
                "http": {
                    "type": ["object", "null"],
                    "description": "HTTP analysis",
                    "properties": {
                        "http_headers": Self::get_http_headers_schema()
                    }
                }
            }
        })
    }

    /// Schema of one cipher suite in `ciphers.*.supported_ciphers` and
    /// `ciphers.*.preferred_cipher`.
    pub fn get_cipher_suite_schema() -> Value {
        json!({
            "type": "object",
            "required": ["hexcode", "openssl_name", "iana_name", "bits"],
            "properties": {
                "hexcode": { "type": "string" },
                "openssl_name": { "type": "string" },
                "iana_name": { "type": "string" },
                "protocol": { "type": "string" },
                "key_exchange": { "type": "string" },
                "authentication": { "type": "string" },
                "encryption": { "type": "string" },
                "mac": { "type": "string" },
                "bits": { "type": "integer", "minimum": 0 },
                "export": { "type": "boolean" }
            }
        })
    }

    /// Schema of `probe_status`, the connectivity preflight of the scan.
    pub fn get_probe_status_schema() -> Value {
        json!({
            "type": "object",
            "description": "Connectivity preflight outcome; error_type Warning with success true means the preflight failed but later phases connected",
            "required": ["success", "error", "error_type", "connection_time_ms", "attempts"],
            "properties": {
                "success": { "type": "boolean" },
                "error": { "type": ["string", "null"] },
                "error_type": {
                    "type": ["string", "null"],
                    "enum": ["Timeout", "ConnectionRefused", "DnsFailure", "TlsHandshakeFailed", "CertificateError", "ProtocolNotSupported", "NetworkError", "Warning", "NotAttempted", "Unknown", null]
                },
                "connection_time_ms": { "type": ["integer", "null"], "minimum": 0 },
                "attempts": { "type": "integer", "minimum": 0 }
            }
        })
    }

    /// Schema of `inconsistencies`, the differences between the addresses of
    /// a multi-IP scan.
    pub fn get_inconsistencies_schema() -> Value {
        let ips = json!({ "type": "array", "items": { "type": "string" } });
        let by_ip = |value: Value| json!({ "type": "object", "additionalProperties": value });
        json!({
            "type": ["array", "null"],
            "description": "Differences between the addresses of a multi-IP scan; null for a single-address scan",
            "items": {
                "type": "object",
                "required": ["inconsistency_type", "severity", "description", "ips_affected", "details"],
                "properties": {
                    "inconsistency_type": {
                        "type": "string",
                        "enum": ["ProtocolSupport", "CipherSuites", "TlsVersions", "Certificates", "SecurityGrade", "SessionResumption", "Alpn", "ClientSimulation", "Intolerance", "ProtocolFeature", "SignatureAlgorithms", "ClientCas", "Fingerprints", "HttpHeaders"]
                    },
                    "severity": { "type": "string", "enum": ["Info", "Low", "Medium", "High", "Critical"] },
                    "description": { "type": "string" },
                    "ips_affected": ips,
                    "details": {
                        "type": "object",
                        "description": "Exactly one key naming the kind of difference",
                        "minProperties": 1,
                        "maxProperties": 1,
                        "properties": {
                            "Protocols": {
                                "type": "object",
                                "properties": {
                                    "protocol": { "type": "string" },
                                    "ips_with_support": ips,
                                    "ips_without_support": ips
                                }
                            },
                            "Certificates": {
                                "type": "object",
                                "properties": { "fingerprints": by_ip(json!({ "type": "string" })) }
                            },
                            "Grades": {
                                "type": "object",
                                "properties": {
                                    "grades": by_ip(json!({
                                        "type": "array",
                                        "description": "[grade, score]",
                                        "items": [{ "type": "string" }, { "type": "integer", "minimum": 0 }]
                                    }))
                                }
                            },
                            "CipherSuites": {
                                "type": "object",
                                "properties": { "differences": by_ip(ips.clone()) }
                            },
                            "SessionResumption": {
                                "type": "object",
                                "properties": {
                                    "ips_with_caching": ips,
                                    "ips_with_tickets": ips,
                                    "ips_without": ips
                                }
                            },
                            "Alpn": {
                                "type": "object",
                                "properties": { "protocols_by_ip": by_ip(ips.clone()) }
                            },
                            "Values": {
                                "type": "object",
                                "description": "The result each address gave for one check (client simulation, intolerance, protocol feature, signature scheme, client CAs, JA3S/JARM fingerprint)",
                                "properties": {
                                    "subject": { "type": "string" },
                                    "values_by_ip": by_ip(json!({ "type": "string" }))
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    /// Schema of `http.http_headers`, the HTTP security header analysis.
    pub fn get_http_headers_schema() -> Value {
        let grade = json!({
            "type": "string",
            "description": "Mozilla HTTP Observatory v2 grade",
            "enum": ["A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D+", "D", "D-", "F"]
        });
        let optional_string = json!({ "type": ["string", "null"] });
        let preload_status = json!({
            "type": "object",
            "description": "HSTS preload list status (only with --hsts-preload)",
            "required": ["domain", "state", "source"],
            "properties": {
                "domain": { "type": "string" },
                "state": { "type": "string", "enum": ["preloaded", "pending", "not_preloaded", "inconclusive"] },
                "list_status": { "type": "string" },
                "preloaded_domain": { "type": "string" },
                "source": {
                    "description": "Api, Cache, or {\"Error\": reason} when the lookup failed",
                    "oneOf": [
                        { "type": "string", "enum": ["Api", "Cache"] },
                        { "type": "object", "required": ["Error"], "properties": { "Error": { "type": "string" } } }
                    ]
                }
            }
        });
        json!({
            "type": ["object", "null"],
            "description": "HTTP security headers analysis",
            "required": ["headers", "issues", "score", "grade"],
            "properties": {
                "headers": {
                    "type": "object",
                    "description": "Response headers of the graded response, keyed by lowercase name",
                    "additionalProperties": { "type": "string" }
                },
                "issues": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["header_name", "severity", "issue_type", "description", "recommendation"],
                        "properties": {
                            "header_name": { "type": "string" },
                            "severity": { "type": "string", "enum": ["Critical", "High", "Medium", "Low", "Info"] },
                            "issue_type": { "type": "string", "enum": ["Missing", "Insecure", "Weak", "Deprecated", "Invalid"] },
                            "description": { "type": "string" },
                            "recommendation": { "type": "string" },
                            "preload_status": preload_status
                        }
                    }
                },
                "score": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Mozilla HTTP Observatory v2 score: 100 minus penalties, plus bonuses when penalties leave at least 90 (can exceed 100)"
                },
                "grade": grade,
                "observatory_tests": {
                    "type": "array",
                    "description": "Observatory v2 tests behind the score, one result each (redirection and subresource-integrity are not modelled)",
                    "items": {
                        "type": "object",
                        "required": ["test", "result", "modifier"],
                        "properties": {
                            "test": { "type": "string" },
                            "result": { "type": "string" },
                            "modifier": { "type": "integer" }
                        }
                    }
                },
                "hsts_analysis": {
                    "type": "object",
                    "properties": {
                        "enabled": { "type": "boolean" },
                        "max_age": { "type": ["integer", "null"], "minimum": 0 },
                        "include_subdomains": { "type": "boolean" },
                        "preload": { "type": "boolean" },
                        "details": { "type": "string" },
                        "grade": grade
                    }
                },
                "hsts_preload": preload_status,
                "hpkp_analysis": {
                    "type": "object",
                    "properties": {
                        "enabled": { "type": "boolean" },
                        "max_age": { "type": ["integer", "null"], "minimum": 0 },
                        "include_subdomains": { "type": "boolean" },
                        "report_uri": optional_string,
                        "pins": { "type": "array", "items": { "type": "string" } },
                        "backup_pins": { "type": "array", "items": { "type": "string" } },
                        "details": { "type": "string" }
                    }
                },
                "cookie_analysis": {
                    "type": "object",
                    "properties": {
                        "cookies": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": { "type": "string" },
                                    "secure": { "type": "boolean" },
                                    "httponly": { "type": "boolean" },
                                    "samesite": optional_string,
                                    "domain": optional_string,
                                    "path": optional_string,
                                    "expires": optional_string
                                }
                            }
                        },
                        "secure_count": { "type": "integer", "minimum": 0 },
                        "httponly_count": { "type": "integer", "minimum": 0 },
                        "samesite_count": { "type": "integer", "minimum": 0 },
                        "insecure_count": { "type": "integer", "minimum": 0 },
                        "details": { "type": "string" },
                        "grade": grade
                    }
                },
                "datetime_check": {
                    "type": "object",
                    "properties": {
                        "server_date": optional_string,
                        "skew_seconds": { "type": ["integer", "null"] },
                        "synchronized": { "type": ["boolean", "null"] },
                        "details": { "type": "string" }
                    }
                },
                "banner_detection": {
                    "type": "object",
                    "properties": {
                        "server": optional_string,
                        "powered_by": optional_string,
                        "application": optional_string,
                        "framework": optional_string,
                        "version_exposed": { "type": "boolean" },
                        "details": { "type": "string" },
                        "grade": grade
                    }
                },
                "reverse_proxy_detection": {
                    "type": "object",
                    "properties": {
                        "detected": { "type": "boolean" },
                        "via_header": optional_string,
                        "x_forwarded_for": { "type": "boolean" },
                        "x_real_ip": { "type": "boolean" },
                        "x_forwarded_proto": { "type": "boolean" },
                        "proxy_type": optional_string,
                        "details": { "type": "string" }
                    }
                },
                "http_status_code": { "type": "integer", "minimum": 100, "maximum": 599 },
                "redirect_location": { "type": "string", "description": "Location header when the graded response is itself a redirect" },
                "redirect_chain": {
                    "type": "array",
                    "description": "Redirects followed before the graded response (content headers are graded on the final response, HSTS on the first)",
                    "items": {
                        "type": "object",
                        "required": ["status", "location"],
                        "properties": {
                            "status": { "type": "integer" },
                            "location": { "type": "string", "description": "Target without userinfo, query or fragment" },
                            "not_followed": {
                                "type": "string",
                                "enum": ["too_many_redirects", "loop", "not_https", "invalid_location", "private_address", "fetch_failed"]
                            }
                        }
                    }
                },
                "server_hostname": { "type": "string", "description": "Value of the Server response header" }
            }
        })
    }

    /// Schema of `ech`, the Encrypted ClientHello verdict of an `--ech` scan.
    pub fn get_ech_schema() -> Value {
        let configs = json!({
            "type": "array",
            "items": {
                "type": "object",
                "required": ["version"],
                "description": "One ECHConfig; only version is set for versions other than 0xfe0d (65037)",
                "properties": {
                    "version": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "config_id": { "type": ["integer", "null"], "minimum": 0, "maximum": 255 },
                    "kem_id": { "type": ["integer", "null"], "description": "HPKE KEM identifier (RFC 9180; 32 = DHKEM(X25519))" },
                    "cipher_suites": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["kdf_id", "aead_id"],
                            "properties": {
                                "kdf_id": { "type": "integer" },
                                "aead_id": { "type": "integer" }
                            }
                        }
                    },
                    "maximum_name_length": { "type": ["integer", "null"] },
                    "public_name": { "type": ["string", "null"], "description": "Outer ClientHello SNI; non-printable bytes replaced by ?" }
                }
            }
        });
        json!({
            "type": "object",
            "description": "Encrypted ClientHello verdict (--ech): accepted with the config the HTTPS record publishes, accepted only with the retry_configs the server sent back (stale DNS, RFC 9849 section 6.1.6), rejected, not published, or inconclusive; omitted when --ech was not requested",
            "required": ["status", "published_configs", "retry_configs"],
            "properties": {
                "status": { "type": "string", "enum": ["accepted", "accepted_after_retry", "rejected", "not_published", "inconclusive"] },
                "published_configs": configs.clone(),
                "retry_configs": {
                    "type": ["array", "null"],
                    "description": "retry_configs the server sent when it rejected ECH; null when it sent none",
                    "items": configs["items"].clone()
                },
                "error_code": { "type": "string", "description": "Why the probe was inconclusive (e.g. dns_lookup_failed, connect_failed, handshake_timeout)" }
            }
        })
    }

    /// Schema of one SCT delivery channel of `certificate_chain.sct_delivery`.
    fn sct_source_schema(kind: impl serde::Serialize, description: &str) -> Value {
        json!({
            "type": kind,
            "description": description,
            "properties": {
                "count": { "type": "integer", "minimum": 0 },
                "log_ids": {
                    "type": "array",
                    "description": "Base64 log IDs (SHA-256 of the log public key) of the v1 SCTs",
                    "items": { "type": "string" }
                },
                "logs": {
                    "type": "array",
                    "description": "The logs of log_ids, in the same order, named from the bundled CT log list (Google's v3 all-logs list); operator and description are null for a log the list lacks",
                    "items": {
                        "type": "object",
                        "required": ["log_id", "operator", "description"],
                        "properties": {
                            "log_id": { "type": "string" },
                            "operator": { "type": ["string", "null"], "description": "Log operator, e.g. Google" },
                            "description": { "type": ["string", "null"], "description": "Log description, e.g. Google Argon2026h1" }
                        }
                    }
                }
            }
        })
    }

    /// Schema of `delegated_credential`, the RFC 9345 verdict of the
    /// certificate phase.
    pub fn get_delegated_credential_schema() -> Value {
        let scheme = |description: &str| json!({ "type": "integer", "minimum": 0, "maximum": 65535, "description": description });
        json!({
            "type": "object",
            "description": "RFC 9345 delegated credential: the certificate phase offers the delegated_credential extension in one TLS 1.3 handshake and validates any credential the server attaches to its leaf certificate (DelegationUsage extension, digitalSignature key usage, expiry and the 7-day maximum, offered key scheme, leaf signature); omitted when the certificate phase did not run",
            "required": ["status", "details"],
            "properties": {
                "status": { "type": "string", "enum": ["not_offered", "inconclusive", "unverified", "verified", "invalid"], "description": "unverified: well-formed, signed with a scheme the verifier lacks (e.g. ed25519)" },
                "certificate_allows_delegation": { "type": "boolean", "description": "The leaf certificate carries the DelegationUsage extension (1.3.6.1.4.1.44363.44)" },
                "certificate_digital_signature": { "type": "boolean", "description": "The leaf certificate's keyUsage allows digitalSignature (or it has no keyUsage)" },
                "valid_time_seconds": { "type": "integer", "minimum": 1, "description": "Credential lifetime in seconds after the leaf's notBefore" },
                "expires_at": { "type": "string", "format": "date-time" },
                "credential_scheme": scheme("dc_cert_verify_algorithm: TLS SignatureScheme of the delegated key"),
                "signature_scheme": scheme("TLS SignatureScheme of the leaf key's signature over the credential"),
                "signature_verified": { "type": "boolean" },
                "issues": { "type": "array", "items": { "type": "string" }, "description": "Reasons a conforming client rejects the credential" },
                "error_code": { "type": "string", "description": "Why the probe was inconclusive (e.g. connection_failed, tls_error)" },
                "details": { "type": "string" }
            }
        })
    }

    /// Schema of `mail_security` (MTA-STS, TLS-RPT and per-MX DANE of an
    /// `--mx` domain; aggregated MX results only).
    pub fn get_mail_security_schema() -> Value {
        let strings = json!({ "type": "array", "items": { "type": "string" } });
        let dnssec = json!({ "type": ["string", "null"], "description": "DNSSEC status label (e.g. secure, insecure, bogus, indeterminate)" });
        json!({
            "type": ["object", "null"],
            "description": "MTA-STS, TLS-RPT and per-MX DANE of an --mx domain (aggregated MX results only)",
            "required": ["domain", "mta_sts", "tls_rpt", "mx_dnssec", "dane"],
            "properties": {
                "domain": { "type": "string" },
                "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Port the MX hosts were scanned on; DANE uses _<port>._tcp TLSA records and the MTA-STS certificate check covers port 25 only (absent in older reports: 25)" },
                "mx_dnssec": { "type": "string", "description": "DNSSEC status of the MX RRset; DANE applies only when secure" },
                "mta_sts": {
                    "type": "object",
                    "required": ["status", "policy_url", "mx_coverage", "errors", "warnings"],
                    "properties": {
                        "status": { "type": "string", "enum": ["not_published", "valid", "invalid", "policy_unavailable", "dns_error"] },
                        "txt_record": { "type": ["string", "null"] },
                        "id": { "type": ["string", "null"] },
                        "policy_url": { "type": "string" },
                        "policy": {
                            "type": ["object", "null"],
                            "properties": {
                                "version": { "type": ["string", "null"] },
                                "mode": { "type": ["string", "null"] },
                                "mx": strings,
                                "max_age": { "type": ["integer", "null"], "minimum": 0 }
                            }
                        },
                        "mx_coverage": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["hostname"],
                                "properties": {
                                    "hostname": { "type": "string" },
                                    "matched_pattern": { "type": ["string", "null"] },
                                    "certificate_valid": { "type": ["boolean", "null"] }
                                }
                            }
                        },
                        "errors": strings,
                        "warnings": strings
                    }
                },
                "tls_rpt": {
                    "type": "object",
                    "required": ["published", "rua", "errors"],
                    "properties": {
                        "published": { "type": "boolean" },
                        "record": { "type": ["string", "null"] },
                        "rua": strings,
                        "errors": strings
                    }
                },
                "dane": {
                    "type": "array",
                    "description": "One entry per MX host, in MX priority order",
                    "items": {
                        "type": "object",
                        "required": ["hostname", "tlsa_name", "status", "records"],
                        "properties": {
                            "hostname": { "type": "string" },
                            "tlsa_name": { "type": "string" },
                            "status": { "type": "string", "enum": ["not_published", "valid", "mismatch", "no_usable_records", "insecure", "bogus", "indeterminate", "certificate_unavailable", "dns_error", "mx_insecure", "mx_bogus", "mx_indeterminate", "anchor_not_presented", "address_insecure", "address_bogus", "address_indeterminate"] },
                            "tlsa_dnssec": dnssec,
                            "address_dnssec": dnssec,
                            "error_code": { "type": ["string", "null"] },
                            "records": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "required": ["usage", "selector", "matching_type", "usage_name", "data", "usable"],
                                    "properties": {
                                        "usage": { "type": "integer", "minimum": 0, "maximum": 255 },
                                        "selector": { "type": "integer", "minimum": 0, "maximum": 255 },
                                        "matching_type": { "type": "integer", "minimum": 0, "maximum": 255 },
                                        "usage_name": { "type": "string" },
                                        "data": { "type": "string", "description": "Certificate association data, lowercase hex" },
                                        "usable": { "type": "boolean" },
                                        "matched": { "type": ["boolean", "null"] },
                                        "failure": { "type": "string", "enum": ["no_match", "chain_not_verified", "name_mismatch", "anchor_not_presented"] }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    /// Get schema for a specific section
    pub fn get_protocol_schema() -> Value {
        json!({
            "type": "object",
            "required": ["protocol", "supported", "inconclusive", "preferred", "ciphers_count"],
            "properties": {
                "protocol": {
                    "type": "string",
                    "enum": ["SSLv2", "SSLv3", "TLS10", "TLS11", "TLS12", "TLS13", "QUIC"]
                },
                "supported": { "type": "boolean" },
                "inconclusive": { "type": "boolean" },
                "preferred": { "type": "boolean" },
                "ciphers_count": { "type": "integer", "minimum": 0 },
                "handshake_time_ms": { "type": ["integer", "null"], "minimum": 0 },
                "heartbeat_enabled": { "type": ["boolean", "null"] },
                "session_resumption_caching": { "type": ["boolean", "null"] },
                "session_resumption_tickets": { "type": ["boolean", "null"] },
                "secure_renegotiation": { "type": ["boolean", "null"] }
            }
        })
    }

    /// Get schema for vulnerability entry
    pub fn get_vulnerability_schema() -> Value {
        json!({
            "type": "object",
            "required": [
                "finding_id", "status", "detection_method", "confidence", "evidence",
                "vuln_type", "vulnerable", "inconclusive", "details", "severity"
            ],
            "properties": {
                "finding_id": {
                    "type": "string",
                    "pattern": "^CR-TLS-[A-Z0-9-]+-[0-9]{3}$"
                },
                "status": {
                    "type": "string",
                    "enum": [
                        "confirmed_vulnerable", "potential_exposure", "not_vulnerable",
                        "inconclusive", "not_applicable", "not_executed"
                    ]
                },
                "detection_method": {
                    "type": "string",
                    "enum": [
                        "active_probe", "protocol_negotiation", "configuration_inference",
                        "timing_analysis", "heuristic"
                    ]
                },
                "confidence": {
                    "type": "string",
                    "enum": ["low", "medium", "high"]
                },
                "evidence": {
                    "type": "object",
                    "required": [
                        "affected_ip", "port", "sni", "protocol", "cipher_suite", "observed",
                        "expected_result", "attempts", "probe_version", "limitations",
                        "references", "remediation", "potentially_intrusive"
                    ],
                    "properties": {
                        "affected_ip": { "type": ["string", "null"] },
                        "port": { "type": ["integer", "null"], "minimum": 1, "maximum": 65535 },
                        "sni": { "type": ["string", "null"] },
                        "protocol": { "type": ["string", "null"] },
                        "cipher_suite": { "type": ["string", "null"] },
                        "observed": { "type": "string" },
                        "expected_result": { "type": "string" },
                        "attempts": { "type": ["integer", "null"], "minimum": 1 },
                        "probe_version": { "type": "string", "minLength": 1 },
                        "limitations": { "type": "array", "items": { "type": "string" } },
                        "references": { "type": "array", "items": { "type": "string" } },
                        "remediation": { "type": "string" },
                        "potentially_intrusive": { "type": "boolean" }
                    }
                },
                "vuln_type": { "type": "string" },
                "vulnerable": { "type": "boolean" },
                "inconclusive": { "type": "boolean" },
                "details": { "type": "string" },
                "severity": {
                    "type": "string",
                    "enum": ["Critical", "High", "Medium", "Low", "Info"]
                },
                "cve": { "type": ["string", "null"] },
                "cwe": { "type": ["string", "null"] }
            }
        })
    }

    /// Validate JSON data against schema
    pub fn validate(data: &Value) -> Result<(), Vec<String>> {
        validation::validate(data)
    }

    /// Validate a `--mx` result (`scan_type` `mx_records`), each MX host's
    /// `scan_results` against the scan result schema
    pub fn validate_mx_collection(data: &Value) -> Result<(), Vec<String>> {
        validation::validate_mx_collection(data)
    }

    /// Export schema to file
    pub fn export_schema(path: &str) -> std::io::Result<()> {
        let schema = Self::get_schema();
        let schema_str = serde_json::to_string_pretty(&schema)?;
        std::fs::write(path, schema_str)?;
        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::scanner::ScanResults;
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
    use serde_json::Value;

    fn assert_validation_error(data: Value, expected: &str) {
        let errors = CipherRunSchema::validate(&data).expect_err("schema validation should fail");
        assert!(
            errors.iter().any(|e| e.contains(expected)),
            "expected validation error containing {expected:?}, got {errors:?}"
        );
    }

    fn valid_scan_json() -> Value {
        json!({
            "schema_version": crate::scanner::results::OUTPUT_SCHEMA_VERSION,
            "scanner_version": env!("CARGO_PKG_VERSION"),
            "ruleset_version": env!("CARGO_PKG_VERSION"),
            "data_version": env!("CARGO_PKG_VERSION"),
            "target": "example.com:443",
            "scan_time_ms": 100,
            "protocols": [],
            "ciphers": {},
            "vulnerabilities": []
        })
    }

    fn versioned_finding_json() -> Value {
        serde_json::from_str(include_str!(
            "../../fixtures/scan-results/1.1-potential-exposure.json"
        ))
        .expect("versioned fixture should be valid JSON")
    }

    #[test]
    fn test_schema_generation() {
        let schema = CipherRunSchema::get_schema();
        assert!(schema.is_object());
        assert!(schema.get("$schema").is_some());
        assert!(schema.get("properties").is_some());
        assert_eq!(
            schema["properties"]["ciphers"]["patternProperties"]["^.*$"]["properties"]["failed_probes"]
                ["type"],
            "integer"
        );
        assert_eq!(
            schema["properties"]["ciphers"]["patternProperties"]["^.*$"]["properties"]["cipher_order"]
                ["enum"],
            serde_json::json!(["server", "client", "undetermined"])
        );
    }

    #[test]
    fn test_validation_valid_data() {
        let data = valid_scan_json();

        let result = CipherRunSchema::validate(&data);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validation_rejects_unknown_schema_version() {
        let mut data = valid_scan_json();
        data["schema_version"] = json!("2.0");

        assert_validation_error(data, "unsupported schema_version 2.0");
    }

    #[test]
    fn test_validation_rejects_non_string_schema_version() {
        let mut data = valid_scan_json();
        data["schema_version"] = json!(11);

        assert_validation_error(data, "schema_version must be a string");
    }

    #[test]
    fn test_validation_rejects_empty_or_non_string_version_metadata() {
        for field in ["scanner_version", "ruleset_version", "data_version"] {
            for value in [json!(""), json!(null)] {
                let mut data = valid_scan_json();
                data[field] = value;
                assert_validation_error(data, &format!("{field} must be a non-empty string"));
            }
        }
    }

    #[test]
    fn test_validation_missing_fields() {
        let data = json!({
            "scan_time_ms": 100
        });

        assert_validation_error(data, "target");
    }

    #[test]
    fn test_validation_target_not_string() {
        let mut data = valid_scan_json();
        data["target"] = json!({
                "hostname": "example.com",
                "port": 443,
                "ip": "93.184.216.34"
        });

        assert_validation_error(data, "Target must be a string");
    }

    #[test]
    fn test_protocol_schema() {
        let schema = CipherRunSchema::get_protocol_schema();
        assert!(schema.is_object());
        assert!(schema.get("properties").is_some());
    }

    #[test]
    fn test_vulnerability_schema_required_fields() {
        let schema = CipherRunSchema::get_vulnerability_schema();
        let required = schema
            .get("required")
            .and_then(|v| v.as_array())
            .expect("required should be array");
        let required_values: Vec<&str> = required.iter().filter_map(|v| v.as_str()).collect();
        assert!(required_values.contains(&"vuln_type"));
        assert!(required_values.contains(&"vulnerable"));
        assert!(required_values.contains(&"inconclusive"));
        assert!(required_values.contains(&"details"));
        assert!(required_values.contains(&"severity"));
        assert!(required_values.contains(&"finding_id"));
        assert!(required_values.contains(&"status"));
        assert!(required_values.contains(&"detection_method"));
        assert!(required_values.contains(&"confidence"));
        assert!(required_values.contains(&"evidence"));
    }

    #[test]
    fn test_dh_group_schema_matches_serialized_sizes() {
        use crate::protocols::intolerance::DhGroupSize;
        let schema = CipherRunSchema::get_schema();
        let dh = &schema["properties"]["dh_group"];
        for size in [
            DhGroupSize::Measured { bits: 1024 },
            DhGroupSize::Undetermined {
                reason: "timeout".to_string(),
            },
        ] {
            let value = serde_json::to_value(size).expect("size serializes");
            for (key, field) in value.as_object().expect("object") {
                assert!(dh["properties"].get(key).is_some(), "dh_group.{key}");
                if key == "status" {
                    let statuses = dh["properties"]["status"]["enum"].as_array().unwrap();
                    assert!(statuses.contains(field), "{field}");
                }
            }
        }
    }

    /// Regression: a DSA, GOST or unrecognised certificate key raises an
    /// `UnsupportedKeyAlgorithm` issue, which the schema's enum did not
    /// list, so the JSON of such a scan failed schema validation.
    #[test]
    fn certificate_issue_types_are_all_in_the_schema() {
        use crate::certificates::validator::IssueType;
        let schema = CipherRunSchema::get_schema();
        let listed = &schema["properties"]["certificate_chain"]["properties"]["validation"]["properties"]
            ["issues"]["items"]["properties"]["issue_type"]["enum"];
        let every = [
            IssueType::Expired,
            IssueType::NotYetValid,
            IssueType::HostnameMismatch,
            IssueType::SelfSigned,
            IssueType::UntrustedCA,
            IssueType::ChainIncomplete,
            IssueType::WeakSignature,
            IssueType::ShortKeyLength,
            IssueType::InsecureRsaExponent,
            IssueType::ExpiringSoon,
            IssueType::MissingExtension,
            IssueType::InvalidDate,
            IssueType::ChainOrder,
            IssueType::ValidityTooLong,
            IssueType::MustStapleNotStapled,
            IssueType::UnsupportedKeyAlgorithm,
        ];
        for issue_type in every {
            // A new variant fails to compile here until it is listed above.
            match issue_type {
                IssueType::Expired
                | IssueType::NotYetValid
                | IssueType::HostnameMismatch
                | IssueType::SelfSigned
                | IssueType::UntrustedCA
                | IssueType::ChainIncomplete
                | IssueType::WeakSignature
                | IssueType::ShortKeyLength
                | IssueType::InsecureRsaExponent
                | IssueType::ExpiringSoon
                | IssueType::MissingExtension
                | IssueType::InvalidDate
                | IssueType::ChainOrder
                | IssueType::ValidityTooLong
                | IssueType::MustStapleNotStapled
                | IssueType::UnsupportedKeyAlgorithm => {}
            }
            let name = serde_json::to_value(issue_type).expect("issue type serializes");
            assert!(
                listed.as_array().expect("enum").contains(&name),
                "{name} missing from the schema"
            );
        }
    }

    #[test]
    fn additional_certificate_chains_have_the_certificate_chain_fields_and_a_key_type() {
        let schema = CipherRunSchema::get_schema();
        let chains = &schema["properties"]["additional_certificate_chains"];
        assert_eq!(chains["type"], "array");
        let item = &chains["items"];
        assert_eq!(item["type"], "object");
        assert_eq!(item["properties"]["key_type"]["enum"][0], "RSA");
        let main = &schema["properties"]["certificate_chain"]["properties"];
        for field in main
            .as_object()
            .expect("certificate_chain properties")
            .keys()
        {
            assert!(item["properties"].get(field).is_some(), "{field}");
        }
    }

    #[test]
    fn test_ech_schema_matches_serialized_report() {
        use crate::protocols::ech::{EchReport, EchStatus, config_list_fixture, parse_config_list};
        let schema = CipherRunSchema::get_schema();
        let ech = &schema["properties"]["ech"];
        let configs = parse_config_list(&config_list_fixture(1, "public.example")).unwrap();
        let mut report = EchReport::inconclusive(configs.clone(), "connect_failed");
        report.retry_configs = Some(configs);
        let value = serde_json::to_value(&report).expect("report serializes");
        for key in value.as_object().expect("object").keys() {
            assert!(ech["properties"].get(key).is_some(), "ech.{key}");
        }
        for key in value["published_configs"][0].as_object().unwrap().keys() {
            assert!(
                ech["properties"]["published_configs"]["items"]["properties"]
                    .get(key)
                    .is_some(),
                "config.{key}"
            );
            assert!(
                ech["properties"]["retry_configs"]["items"]["properties"]
                    .get(key)
                    .is_some(),
                "retry.{key}"
            );
        }
        let statuses = ech["properties"]["status"]["enum"].as_array().unwrap();
        for status in [
            EchStatus::Accepted,
            EchStatus::AcceptedAfterRetry,
            EchStatus::Rejected,
            EchStatus::NotPublished,
            EchStatus::Inconclusive,
        ] {
            let status = serde_json::to_value(status).unwrap();
            assert!(statuses.contains(&status), "{status}");
        }
    }

    #[test]
    fn test_sct_delivery_schema_matches_serialized_report() {
        use crate::certificates::ct::{SctDeliveryReport, SctLog, SctSource};
        let schema = CipherRunSchema::get_schema();
        let sct_delivery = &schema["properties"]["certificate_chain"]["properties"]["sct_delivery"];
        let log = SctLog {
            log_id: "bG9n".to_string(),
            operator: Some("Op".to_string()),
            description: None,
        };
        let source = SctSource {
            count: 1,
            log_ids: vec!["bG9n".to_string()],
            logs: vec![log.clone()],
        };
        let log_schema = &sct_delivery["properties"]["embedded"]["properties"]["logs"]["items"];
        for key in serde_json::to_value(&log)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
        {
            assert!(log_schema["properties"].get(key).is_some(), "logs.{key}");
        }
        let report = SctDeliveryReport {
            embedded: source.clone(),
            tls_extension: Some(source.clone()),
            ocsp_response: None,
        };
        let value = serde_json::to_value(&report).expect("report serializes");
        for (channel, data) in value.as_object().expect("object") {
            let channel_schema = &sct_delivery["properties"][channel];
            assert!(channel_schema.is_object(), "sct_delivery.{channel}");
            for key in data.as_object().into_iter().flat_map(|data| data.keys()) {
                assert!(
                    channel_schema["properties"].get(key).is_some(),
                    "sct_delivery.{channel}.{key}"
                );
            }
        }
        assert_eq!(sct_delivery["properties"]["embedded"]["type"], "object");
        assert_eq!(
            sct_delivery["properties"]["ocsp_response"]["type"],
            serde_json::json!(["object", "null"])
        );
    }

    #[test]
    fn test_delegated_credential_schema_matches_serialized_report() {
        use crate::certificates::delegated_credentials::{
            DelegatedCredentialReport, DelegatedCredentialStatus,
        };
        let schema = CipherRunSchema::get_schema();
        let credential = &schema["properties"]["delegated_credential"];
        let mut report = DelegatedCredentialReport::inconclusive("tls_error");
        report.certificate_allows_delegation = Some(true);
        report.certificate_digital_signature = Some(true);
        report.valid_time_seconds = Some(3600);
        report.expires_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
        report.credential_scheme = Some(0x0403);
        report.signature_scheme = Some(0x0403);
        report.signature_verified = Some(true);
        report.issues = vec!["expired".to_string()];
        let value = serde_json::to_value(&report).expect("report serializes");
        for key in value.as_object().expect("object").keys() {
            assert!(
                credential["properties"].get(key).is_some(),
                "delegated_credential.{key}"
            );
        }
        let statuses = credential["properties"]["status"]["enum"]
            .as_array()
            .unwrap();
        for status in [
            DelegatedCredentialStatus::NotOffered,
            DelegatedCredentialStatus::Inconclusive,
            DelegatedCredentialStatus::Unverified,
            DelegatedCredentialStatus::Verified,
            DelegatedCredentialStatus::Invalid,
        ] {
            let status = serde_json::to_value(status).unwrap();
            assert!(statuses.contains(&status), "{status}");
        }
    }

    #[test]
    fn test_mail_security_schema_matches_serialized_report() {
        use crate::mail_security::dane::DaneStatus;
        use crate::mail_security::mta_sts::MtaStsStatus;
        let schema = CipherRunSchema::get_schema();
        let mail = &schema["properties"]["mail_security"];
        let report =
            serde_json::to_value(crate::output::mail_security_tables::tests::mail_report())
                .expect("report serializes");
        let props = mail["properties"].as_object().expect("properties");
        for key in report.as_object().expect("object").keys() {
            assert!(props.contains_key(key), "schema lacks mail_security.{key}");
        }
        for (section, value) in [
            ("mta_sts", &report["mta_sts"]),
            ("tls_rpt", &report["tls_rpt"]),
        ] {
            for key in value.as_object().expect("object").keys() {
                assert!(
                    mail["properties"][section]["properties"].get(key).is_some(),
                    "{section}.{key}"
                );
            }
        }
        let dane_item = &mail["properties"]["dane"]["items"];
        for key in report["dane"][0].as_object().expect("object").keys() {
            assert!(dane_item["properties"].get(key).is_some(), "dane.{key}");
        }
        for key in report["dane"][0]["records"][0]
            .as_object()
            .expect("object")
            .keys()
        {
            assert!(
                dane_item["properties"]["records"]["items"]["properties"]
                    .get(key)
                    .is_some(),
                "record.{key}"
            );
        }
        let dane_enum = dane_item["properties"]["status"]["enum"]
            .as_array()
            .expect("enum");
        for status in [
            DaneStatus::NotPublished,
            DaneStatus::Valid,
            DaneStatus::Mismatch,
            DaneStatus::NoUsableRecords,
            DaneStatus::Insecure,
            DaneStatus::Bogus,
            DaneStatus::Indeterminate,
            DaneStatus::CertificateUnavailable,
            DaneStatus::DnsError,
            DaneStatus::MxInsecure,
            DaneStatus::MxBogus,
            DaneStatus::MxIndeterminate,
            DaneStatus::AnchorNotPresented,
            DaneStatus::AddressInsecure,
            DaneStatus::AddressBogus,
            DaneStatus::AddressIndeterminate,
        ] {
            assert!(dane_enum.contains(&serde_json::to_value(status).expect("status")));
        }
        let sts_enum = mail["properties"]["mta_sts"]["properties"]["status"]["enum"]
            .as_array()
            .expect("enum");
        for status in [
            MtaStsStatus::NotPublished,
            MtaStsStatus::Valid,
            MtaStsStatus::Invalid,
            MtaStsStatus::PolicyUnavailable,
            MtaStsStatus::DnsError,
        ] {
            assert!(sts_enum.contains(&serde_json::to_value(status).expect("status")));
        }
    }

    #[test]
    fn test_schema_contains_title() {
        let schema = CipherRunSchema::get_schema();
        let title = schema.get("title").and_then(|v| v.as_str());
        assert_eq!(title, Some("CipherRun Scan Results"));
    }

    #[test]
    fn test_schema_uses_serialized_result_group_names() {
        let schema = CipherRunSchema::get_schema();
        let properties = schema
            .get("properties")
            .and_then(|v| v.as_object())
            .expect("schema properties should be an object");

        assert!(properties.contains_key("http"));
        assert!(!properties.contains_key("http_headers"));
        assert!(properties.contains_key("certificate_chain"));
        assert!(!properties.contains_key("certificate"));
        assert!(properties.contains_key("fingerprints"));
        assert!(properties.contains_key("advanced"));
        assert!(
            properties
                .get("http")
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("http_headers"))
                .is_some()
        );
        assert!(
            properties
                .get("fingerprints")
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("ja3_fingerprint"))
                .is_some()
        );
        assert!(
            properties
                .get("advanced")
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("cdn_detection"))
                .is_some()
        );
        assert!(
            properties
                .get("advanced")
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("load_balancer_info"))
                .is_some()
        );
        assert!(
            properties
                .get("rating")
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("ssl_rating"))
                .is_some()
        );
        let grade_values = properties
            .get("rating")
            .and_then(|v| v.get("properties"))
            .and_then(|v| v.get("ssl_rating"))
            .and_then(|v| v.get("properties"))
            .and_then(|v| v.get("grade"))
            .and_then(|v| v.get("enum"))
            .and_then(|v| v.as_array())
            .expect("rating grade enum should be present");
        assert!(grade_values.iter().any(|v| v == "Unverified"));
        assert!(!grade_values.iter().any(|v| v == "B+"));
    }

    #[test]
    fn test_supported_cipher_schema_matches_serialized_cipher_suites() {
        let schema = CipherRunSchema::get_schema();
        let items = schema
            .pointer(
                "/properties/ciphers/patternProperties/^.*$/properties/supported_ciphers/items",
            )
            .expect("supported cipher item schema should be present");
        let cipher = serde_json::to_value(crate::ciphers::CipherSuite {
            hexcode: "c02f".to_string(),
            openssl_name: "ECDHE-RSA-AES128-GCM-SHA256".to_string(),
            iana_name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "ECDH".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AESGCM(128)".to_string(),
            mac: "AEAD".to_string(),
            bits: 128,
            export: false,
        })
        .unwrap();

        assert_eq!(items["type"], "object");
        let properties = items["properties"].as_object().unwrap();
        for (field, value) in cipher.as_object().unwrap() {
            let expected = match value {
                Value::String(_) => "string",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "integer",
                other => panic!("unexpected cipher field type: {other:?}"),
            };
            assert_eq!(properties[field]["type"], expected, "{field}");
        }
    }

    #[test]
    fn test_certificate_chain_schema_includes_leaf_fields() {
        let schema = CipherRunSchema::get_schema();
        let certificate_chain = schema
            .get("properties")
            .and_then(|v| v.get("certificate_chain"))
            .and_then(|v| v.get("properties"))
            .and_then(|v| v.get("chain"))
            .and_then(|v| v.get("properties"))
            .and_then(|v| v.get("certificates"))
            .and_then(|v| v.get("items"))
            .and_then(|v| v.get("properties"))
            .and_then(|v| v.as_object())
            .expect("certificate leaf schema should be present");

        for field in [
            "subject",
            "issuer",
            "serial_number",
            "public_key_size",
            "rsa_exponent",
            "is_ca",
            "fingerprint_sha256",
            "certificate_transparency",
        ] {
            assert!(
                certificate_chain.contains_key(field),
                "missing field {field}"
            );
        }

        assert_eq!(
            schema
                .get("properties")
                .and_then(|v| v.get("certificate_chain"))
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("validation"))
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("trusted_ca"))
                .and_then(|v| v.get("type"))
                .and_then(|v| v.as_array())
                .map(|types| types.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()),
            Some(vec!["string", "null"])
        );

        assert!(
            schema
                .get("properties")
                .and_then(|v| v.get("certificate_chain"))
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("validation"))
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("platform_trust"))
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("per_certificate"))
                .is_some()
        );

        assert_eq!(
            schema
                .get("properties")
                .and_then(|v| v.get("certificate_chain"))
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("revocation"))
                .and_then(|v| v.get("properties"))
                .and_then(|v| v.get("status"))
                .and_then(|v| v.get("enum"))
                .and_then(|v| v.as_array())
                .map(|values| values.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()),
            Some(vec!["Good", "Revoked", "Unknown", "Error", "NotChecked"])
        );
    }

    #[test]
    fn test_validation_non_object_root() {
        let data = json!("not-an-object");
        assert_validation_error(data, "Root must be an object");
    }

    #[test]
    fn test_export_schema_writes_file() {
        let path = std::env::temp_dir().join("cipherrun-schema.json");
        CipherRunSchema::export_schema(path.to_str().unwrap()).expect("export should succeed");
        let contents = std::fs::read_to_string(&path).expect("read should succeed");
        assert!(contents.contains("CipherRun Scan Results"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_protocol_schema_includes_tls12() {
        let schema = CipherRunSchema::get_protocol_schema();
        let enum_values = schema
            .get("properties")
            .and_then(|p| p.get("protocol"))
            .and_then(|p| p.get("enum"))
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(enum_values.iter().any(|v| v == "TLS12"));
        assert!(!enum_values.iter().any(|v| v == "TLS 1.2"));
    }

    #[test]
    fn test_validation_target_number() {
        let mut data = valid_scan_json();
        data["target"] = json!(443);

        assert_validation_error(data, "Target must be a string");
    }

    #[test]
    fn test_validation_rejects_negative_scan_time() {
        let mut data = valid_scan_json();
        data["scan_time_ms"] = json!(-1);

        assert_validation_error(data, "scan_time_ms must be a non-negative integer");
    }

    #[test]
    fn test_validation_accepts_serialized_scan_results_with_inconclusive_states() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 100,
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS12,
                supported: false,
                inconclusive: true,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: true,
                details: "probe timed out".to_string(),
                cve: None,
                cwe: Some("CWE-200".to_string()),
                severity: Severity::High,
            }],
            ..Default::default()
        };

        let data = serde_json::to_value(results).expect("scan results should serialize");
        let result = CipherRunSchema::validate(&data);
        assert!(result.is_ok(), "{:?}", result);
    }

    #[test]
    fn test_validation_accepts_legacy_1_0_findings() {
        let mut data = valid_scan_json();
        data["schema_version"] = json!("1.0");
        data["vulnerabilities"] = json!([{
            "vuln_type": "Heartbleed",
            "vulnerable": false,
            "inconclusive": false,
            "details": "No memory leak observed",
            "cve": "CVE-2014-0160",
            "cwe": "CWE-200",
            "severity": "Info"
        }]);

        assert!(CipherRunSchema::validate(&data).is_ok());
    }

    #[test]
    fn test_validation_requires_enriched_findings_in_1_1() {
        let mut data = valid_scan_json();
        data["vulnerabilities"] = json!([{
            "vuln_type": "Heartbleed",
            "vulnerable": false,
            "inconclusive": false,
            "details": "No memory leak observed",
            "severity": "Info"
        }]);

        assert_validation_error(data, "missing required fields");
    }

    #[test]
    fn test_versioned_fixture_validates_and_deserializes() {
        let fixture = include_str!("../../fixtures/scan-results/1.1-potential-exposure.json");
        let data: Value = serde_json::from_str(fixture).expect("fixture should be valid JSON");
        CipherRunSchema::validate(&data).expect("fixture should satisfy schema 1.1");

        let results: ScanResults =
            serde_json::from_value(data).expect("fixture should deserialize as scan results");
        assert_eq!(results.scan_metadata.schema_version, "1.1");
        assert_eq!(
            results.vulnerabilities[0].status(),
            crate::vulnerabilities::FindingStatus::PotentialExposure
        );
    }

    #[test]
    fn test_validation_rejects_finding_status_that_conflicts_with_legacy_flags() {
        let fixture = include_str!("../../fixtures/scan-results/1.1-potential-exposure.json");
        let mut data: Value = serde_json::from_str(fixture).expect("fixture should be valid JSON");
        data["vulnerabilities"][0]["status"] = json!("not_vulnerable");

        assert_validation_error(data, "status conflicts with legacy flags");
    }

    #[test]
    fn test_validation_accepts_all_finding_statuses_consistent_with_legacy_flags() {
        for (vuln_type, vulnerable, inconclusive, status) in [
            ("BREACH", true, false, "confirmed_vulnerable"),
            ("BREACH", true, true, "potential_exposure"),
            ("BREACH", false, true, "inconclusive"),
            ("BREACH", false, false, "not_vulnerable"),
            ("GREASE", false, false, "not_applicable"),
            ("BREACH", false, false, "not_executed"),
        ] {
            let mut data = versioned_finding_json();
            let finding = &mut data["vulnerabilities"][0];
            finding["vuln_type"] = json!(vuln_type);
            finding["vulnerable"] = json!(vulnerable);
            finding["inconclusive"] = json!(inconclusive);
            finding["status"] = json!(status);

            CipherRunSchema::validate(&data)
                .unwrap_or_else(|errors| panic!("{status} should validate: {errors:?}"));
        }
    }

    #[test]
    fn test_validation_rejects_invalid_finding_evidence_fields() {
        for (field, invalid_value, expected) in [
            ("observed", json!(1), "field observed must be a string"),
            (
                "expected_result",
                json!(false),
                "field expected_result must be a string",
            ),
            (
                "probe_version",
                json!(null),
                "field probe_version must be a string",
            ),
            (
                "remediation",
                json!([]),
                "field remediation must be a string",
            ),
            (
                "limitations",
                json!(["valid", 1]),
                "field limitations must be an array of strings",
            ),
            (
                "references",
                json!("https://example.test"),
                "field references must be an array of strings",
            ),
            ("sni", json!(false), "field sni must be null or a string"),
            (
                "protocol",
                json!(7),
                "field protocol must be null or a string",
            ),
            (
                "cipher_suite",
                json!([]),
                "field cipher_suite must be null or a string",
            ),
            (
                "affected_ip",
                json!("127.1"),
                "field affected_ip must be null or an IP address",
            ),
            (
                "potentially_intrusive",
                json!("false"),
                "field potentially_intrusive must be boolean",
            ),
            (
                "attempts",
                json!(0),
                "field attempts must be null or positive",
            ),
            (
                "attempts",
                json!(-1),
                "field attempts must be null or positive",
            ),
            ("port", json!(0), "field port must be null or 1-65535"),
            ("port", json!(65536), "field port must be null or 1-65535"),
        ] {
            let mut data = versioned_finding_json();
            data["vulnerabilities"][0]["evidence"][field] = invalid_value;
            assert_validation_error(data, expected);
        }

        let mut data = versioned_finding_json();
        data["vulnerabilities"][0]["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("attempts");
        assert_validation_error(data, "evidence missing required fields");
    }

    #[test]
    fn test_validation_rejects_protocol_missing_inconclusive() {
        let mut data = valid_scan_json();
        data["protocols"] = json!([{
                "protocol": "TLS12",
                "supported": false,
                "preferred": false,
                "ciphers_count": 0
        }]);

        assert_validation_error(data, "Protocol at index 0");
    }

    #[test]
    fn test_validation_rejects_wrong_result_group_shapes() {
        for (field, value, expected) in [
            ("protocols", json!("TLS12"), "protocols must be an array"),
            (
                "protocols",
                json!(["TLS12"]),
                "Protocol at index 0 must be an object",
            ),
            (
                "vulnerabilities",
                json!("Heartbleed"),
                "vulnerabilities must be an array",
            ),
            (
                "vulnerabilities",
                json!([null]),
                "Vulnerability at index 0 must be an object",
            ),
            ("ciphers", json!([]), "ciphers must be an object"),
        ] {
            let mut data = valid_scan_json();
            data[field] = value;

            assert_validation_error(data, expected);
        }
    }

    #[test]
    fn test_validation_rejects_protocol_invalid_field_types() {
        let mut data = valid_scan_json();
        data["protocols"] = json!([{
                "protocol": "TLS 1.2",
                "supported": "false",
                "inconclusive": false,
                "preferred": false,
                "ciphers_count": -1
        }]);

        let result = CipherRunSchema::validate(&data);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("Protocol at index 0 has invalid protocol"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("field supported must be boolean"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("field ciphers_count must be a non-negative integer"))
        );
    }

    #[test]
    fn test_validation_rejects_vulnerability_missing_details() {
        let mut data = valid_scan_json();
        data["vulnerabilities"] = json!([{
                "vuln_type": "Heartbleed",
                "vulnerable": false,
                "inconclusive": true,
                "severity": "High"
        }]);

        assert_validation_error(data, "Vulnerability at index 0");
    }

    #[test]
    fn test_validation_rejects_vulnerability_invalid_field_types() {
        let mut data = valid_scan_json();
        data["vulnerabilities"] = json!([{
                "vuln_type": 7,
                "vulnerable": "false",
                "inconclusive": false,
                "details": null,
                "severity": "banana"
        }]);

        let result = CipherRunSchema::validate(&data);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("field vuln_type must be a string"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("field vulnerable must be boolean"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("field details must be a string"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("Vulnerability at index 0 has invalid severity"))
        );
    }

    #[test]
    fn test_validation_rejects_optional_result_groups_with_wrong_types() {
        let mut data = valid_scan_json();
        data["certificate_chain"] = json!([]);
        data["rating"] = json!("A");
        data["http"] = json!(false);

        let result = CipherRunSchema::validate(&data);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("certificate_chain must be an object or null"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("rating must be an object or null"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("http must be an object or null"))
        );
    }

    #[test]
    fn test_validation_result_helpers() {
        let ok = ValidationResult::success();
        assert!(ok.valid);
        assert!(ok.errors.is_empty());

        let fail = ValidationResult::failure(vec!["err".to_string()]);
        assert!(!fail.valid);
        assert_eq!(fail.errors.len(), 1);
    }
}
