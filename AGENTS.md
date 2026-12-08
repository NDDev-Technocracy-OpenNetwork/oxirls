# Working on oxirls

Run `just setup` to fetch dependencies, then `just check`, `just test`, and
`just verify`. For the real database suite, set `OXIRLS_TEST_ADMIN_URL` to
the admin URL of a disposable PostgreSQL server and run `just test-pg`.

Keep the core driver agnostic. The SQLx integration owns database access and
errors. Use bound parameters for transaction settings. Preserve the scope and
mode of a guard when adding entry points or lifecycle methods. Keep SQLx
macro metadata current when changing checked fixture queries.

Submit pull requests against `dev`. Add no unsafe code. Keep tests, docs, and
fixtures suitable for publication.
