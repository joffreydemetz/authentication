# Changelog

All notable changes to `jdz/authentication`. Versions follow [semantic versioning](https://semver.org/).

## 4.0.0 — 2026-12-27

PHP >= 8.5, tested on 8.5 and 8.6. A login gives the same outcome as in 3.7. The 3.7 line stays open for
fixes on PHP 8.2 to 8.4. How to move: [UPGRADE.md](UPGRADE.md).

### Changed

- `DatabaseConnector` takes its settings as named arguments instead of an array. A misspelt setting is
  an error; 3.x ignored it, so `checkBaned` let banned accounts in.
- The user id may be a string (a UUID): `getUserId()`, `setUserId()`, `success()`,
  `createSuccessResult()` and `ArrayConnector::addUser()`. An integer written as text is still read as an
  int. `DatabaseConnector` cut any other key to its leading digits (`12ab…` was user 12), and
  `ArrayConnector` dropped a constructor user's text id.
- `AuthenticationResult`, `AuthenticationException` and `Authentication` are `final`.
- `AbstractConnector::DUMMY_HASH` is typed `string`.
- `DatabaseConnector` needs `jdz/database` 2.4 or 3.

### Added

- `DatabaseConnector`: `idColumn` (the key was always `id`).
- `AbstractConnector::userId()` and `text()`, for connectors of your own.
- The parameters that carry a password are `#[\SensitiveParameter]`: a database error no longer shows
  the visitor's password in its trace.

### Fixed

- `ArrayConnector` called directly without an identifier or a password answers "unknown user", as the
  other connectors do (it was a warning, then a `TypeError`).

### Removed

- `AuthenticationResult::setStatus()`: the outcome is given once, by `success()` or `failure()`.
- `Connector\ConnectorInterface`: use `Contract\ConnectorInterface`.
- `PasswordHasherInterface::needsRehash()`.

### Tests

- PHPUnit 13.

## 3.7.0 — 2026-12-20

PHP 8.2 to 8.6 compatibility; still `php >=8.2`. Read [UPGRADE.md](UPGRADE.md) for what 4.0.0 changes.

- **Fixed — `DatabaseConnector` on SQLite and PostgreSQL** (broken since 3.6.9): the table prefix is applied before the table name is quoted. Those drivers quote with `"…"`, which the prefix replacement skips, so the query asked for a table literally named `#__user`. MySQL and MariaDB (backticks) were not affected and get the same SQL as before.
- **Fixed — `BasicConnector` timing on PHP 8.2 / 8.3**: a plain password is hashed with bcrypt cost 12 on every PHP version (`PASSWORD_DEFAULT` is cost 10 before 8.4), the cost of the dummy hash an unknown identifier is checked against, so both take the same time. It is hashed at the first login, not on every request that builds the connector; a password given already hashed is kept as is.
- **Fixed — `ArrayConnector`**: an unknown identifier is checked against a hash the connector stores (the hasher's own algorithm and cost) instead of the fixed bcrypt one, which a hasher of another algorithm may not read; the fixed hash is used only when there is no user. Users given to the constructor of any shape are not an error at login: an id given as a numeric string is read as an int, a missing or other id as none, a user without a password never matches (each was a `TypeError` or an "Undefined array key" warning).
- **Fixed**: an int or a float in a user's email, username, first or last name is read as text, any other type is left out (a database driver returning native types made a correct login a `TypeError`).
- **Fixed**: a form feed around the identifier is trimmed on every PHP version (PHP 8.6's `trim()` strips it, 8.2–8.5 did not).
- `AbstractConnector::dummyHash()`: the hash an unknown user's password is checked against, for a connector whose stored hashes use another algorithm or cost.
- **Deprecated**: `PasswordHasherInterface::needsRehash()` (nothing in the package calls it); removed from the interface in 4.0.0.
- Example 03 uses the built-in `DatabaseConnector` on jdz/database; example 05 (`05-custom-connector.php`, was `05-advanced-mysql.php`) shows a connector of your own in the order that hides whether an account exists. Both examples used to answer an unknown account without the dummy check, and 05 told a visitor that an account was disabled before checking the password.
- Docblocks on every public and protected method; README: writing a connector, the timing with several connectors, `ACCOUNT_LOCKED` (returned by your own connectors only), the "Invalid credentials" message.
- Removed the unused `bootstrap.php` and `config.php.dist`, and the `jdz/data` development dependency; `composer.json` suggests no PDO extension (they belong to jdz/database).
- Development: tests fail on any PHP deprecation; run on PHP 8.2 to 8.6; a `DatabaseConnector` test on a real SQLite database.

## 3.6.9 — 2026-10-11

- `DatabaseConnector` quotes the table and column names through the database (`` `#__user` ``, `` `email` ``): they come from the config only, but a column named like a keyword or a table with a space now works, and nothing can ride on them (they were concatenated).

## 3.6.8 — 2026-10-10

- An unknown user and a wrong password get the same message ("Invalid credentials") and the same hashing time (the not-found path verifies against a dummy hash): neither tells whether the account exists.
- `"0"` is a valid identifier or password; a numeric identifier or password is read as text, any other non-string as missing (it was a `TypeError`).
- `supports()` normalises the credentials like `authenticate()`.
- Plain-password mode compares with `hash_equals()`.
- `DatabaseConnector` reads only its documented options (`name` and `database` were overwritable; `checkBanned => 1` was a `TypeError`).

## 3.6.7 — 2026-10-04

- `JDZ\Authentication\Connector\ConnectorInterface` is back as a deprecated alias of `Contract\ConnectorInterface` (3.6.0 had removed the old name).

## 3.6.6 — 2026-07-08

- `DatabaseConnector`: configurable extra display columns (`extraColumns` / `setExtraColumns()`).

## 3.6.5 — 2026-06-20

- Development dependency `jdz/database` ^2.1.

## 3.6.4 — 2026-04-09

- PHPUnit 11.

## 3.6.3 — 2026-03-01

- `DatabaseConnector` uses `JDZ\Database\Contract\DatabaseInterface`.

## 3.6.1, 3.6.2 — 2026-02-10

- Test tooling only.

## 3.6.0 — 2026-02-05

- Banned / unconfirmed handling in `DatabaseConnector`; `ArrayConnector`; `Contract\AuthenticationInterface` and `Contract\PasswordHasherInterface`.
- **Breaking**: `ConnectorInterface` moved to `JDZ\Authentication\Contract\` (aliased again since 3.6.7).

## 3.5.0 — 2026-02-04

- **Breaking**: `AuthenticationResult` replaces `AuthenticationResponse`; `AbstractConnector`.

## 3.0.0 — 2025-12-05

- Rewrite for PHP 8, with tests and examples.

## Earlier

1.1.0 (2017-12-03) to 2.0.2 (2018-05-29): see the git history.
