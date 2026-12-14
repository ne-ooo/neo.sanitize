# Third-Party Test Corpus

`dompurify-v3.5.1.json` contains modified test fixtures from DOMPurify.

- Project: DOMPurify
- Source: `test/fixtures/expect.mjs`
- Version: 3.5.1
- Commit: `64db587148c15e3c7be227f360e0c6d2f139e536`
- Source SHA-256: `1c8f8dad1874fcd375665070a8e2be8e011b63a6d6b2ce27ab08585e324eef75`
- Copyright: Cure53 and other contributors
- License: Apache License 2.0
- Repository: <https://github.com/cure53/DOMPurify>

neo.sanitize retained each payload and each available title. It added stable labels for untitled fixtures.

neo.sanitize removed the DOMPurify-specific expected output.

neo.sanitize checks its own HTML-only security invariants. DOMPurify and Cure53 do not endorse these modifications.

The full Apache License 2.0 is in `LICENSE-DOMPURIFY.txt`.
