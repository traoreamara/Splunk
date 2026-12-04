[gateway]
listen_host = <string>
* Address the gateway listens on. Default 127.0.0.1. Any non-loopback address requires tls_cert and tls_key (RM-012.2).
listen_port = <integer>
* Default 8890.
edition = community|enterprise
* Default community.
vault_ttl_hours = <integer>
* Lifetime of encrypted token mappings in the vault. Default 24.
upstream_timeout = <integer>
* Seconds. Default 180. Must stay below the client timeout (AI Toolkit: 200).
refresh_seconds = <integer>
* Configuration refresh period of the service. Default 30.
max_body_bytes = <integer>
* Default 4194304.
tls_cert = <path>
tls_key = <path>
