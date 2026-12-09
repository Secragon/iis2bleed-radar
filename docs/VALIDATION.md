# Validation

The repository includes offline unit tests for discovery, HTTP collection, H3 advertisement parsing, signal classification and grouping. A local QUIC server validates the real `h3` ALPN handshake. Other fixtures use invented hostnames and responses. The GUI smoke test opens a real Qt window offscreen without scanning a site; the packaged smoke test also starts and closes the frozen executable.

Run locally:

```sh
python -m unittest discover -s tests -v
python scripts/smoke_gui.py
```

GitHub Actions runs those checks on Windows and Linux, builds a portable package on each platform, starts the frozen GUI offscreen, and publishes both files with SHA-256 checksums for version tags.

The example screenshot uses invented `example.test` rows. The tests validate that the classifier handles known evidence and caveats; they do not establish completeness of public asset discovery, patch detection or exploitability. There is no active vulnerability probe to test.
