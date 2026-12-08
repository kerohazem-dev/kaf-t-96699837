# Kero AutoFill 1.2.0 (private test build)
- extension/: Chrome MV3 extension (load unpacked). Excel/CSV driven form autofill, per-site mapping, xlsx report.
- server/worker.js: Cloudflare Worker license server (KV binding LIC, secret ADMIN_HASH). Live at https://kaf-license.kerohazem405.workers.dev (admin page at /admin).
- tools/KeroAutoFill-CodeGenerator.html: offline signed-code generator (needs the owner seed, never stored here).
No secrets here: only the public verification key.
