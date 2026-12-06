# Files for `inspect` that no tool of their format made

The files in `tests/fixtures/inspect` were made by the tool of their format. The files here were
not: each was built for one test in `tests/cli.rs`, and `inspect_tells_what_others_made` does not
read this directory.

| Files | Made with | Read by |
|---|---|---|
| `age-x25519.age`, `age-two.age`, `age-x25519.armor` | a script, from the description of the age format, not with the `age` tool. The first has one X25519 recipient; the second has an X25519 recipient and an `ssh-ed25519` one, whose stanza has the right form but random content; the third is the first in age's armored form | `inspect_tells_an_age_file_from_its_header` |
| `bundle-key-iterations-9-bytes.p12` | `openssl pkcs12 -export` (a throwaway key, `CN=example`, passphrase `test`), then one INTEGER, the iteration count for its private key, replaced by a nine-byte one, and the lengths around it encoded again; its MAC no longer verifies | `inspect_shows_no_number_for_an_iteration_count_that_does_not_fit` |
