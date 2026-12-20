# Upgrade Guide

## From 3.x to 4.0.0

4.0.0 requires **PHP 8.5**. Until you move, stay on `^3.7`: 3.7.0 runs on PHP 8.2 to 8.6 without a
deprecation and keeps receiving fixes on the `3.7` branch.

### Requirements

- `"php": ">=8.5"`; the test suite moves to PHPUnit 13.

### Strict types

Every file already declares `strict_types=1` (since 3.x). Your own calls are not affected: strict mode
follows the file that makes the call.

### Removed

- **`JDZ\Authentication\Connector\ConnectorInterface`**, the alias kept since 3.6.7: use
  `JDZ\Authentication\Contract\ConnectorInterface`.
- **`PasswordHasherInterface::needsRehash()`** leaves the interface (deprecated in 3.7.0, never called
  by the package). An implementation may keep the method; rehashing belongs to the code that writes
  the users (jdz/user).

### Planned, settled with the release

- `AuthenticationResult` and `AuthenticationException` become `final` (their `new static()` is unsafe
  for a subclass), and the result may lose its setters (`setStatus()` first): a result is built by a
  connector, not changed afterwards.
- `AuthenticationResult::getUserId()` may return `int|string|null`, for string or UUID keys.
- `DatabaseConnector`: an `idColumn` option (the key is hardcoded to `id`), and its options as
  constructor arguments instead of a string-keyed array.
- `Authentication` becomes `final`, its `$connectors` private.
