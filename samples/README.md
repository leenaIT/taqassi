# Static scanner fixtures

These two projects are scanned as text. **Never run, import, serve, or install
them.** They are not part of Taqassi's frontend or API.

`vulnerable-project` contains the seven deliberately unsafe cases requested for
Phase 3, a dependency manifest with an old version, and an invented generic
API token. The token has never been issued by a provider.

`clean-project` contains the safe counterparts and a newer dependency manifest.
Its cryptographic key and API token come from the environment; validation does
not request, read, or set either value. No sample dependency is installed.

The clean examples remove the specific tested unsafe patterns; they are not
complete production endpoints. For example, the file-path containment check is
not a full defense against filesystem races, and an AES-GCM caller must still
manage key size, nonces, authentication data, and rotation correctly.
