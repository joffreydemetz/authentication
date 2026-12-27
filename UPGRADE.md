# Upgrade Guide

## From 3.x to 4.0.0

4.0.0 requires **PHP 8.5** and runs on 8.6. A login gives the same outcome as in 3.7. On PHP 8.2 to 8.4,
stay on the 3.7 line (`^3.7`): it still gets fixes.

`DatabaseConnector` needs `jdz/database` 2.4 or 3.

### DatabaseConnector's settings

They are named arguments now. The names are the same, so an array can be unpacked:

```php
// 3.x
new DatabaseConnector($db, ['table' => 'members', 'checkBanned' => true]);
// 4.0.0
new DatabaseConnector($db, table: 'members', checkBanned: true);
new DatabaseConnector($db, ...['table' => 'members', 'checkBanned' => true]);
```

- An array as second argument is a `TypeError`.
- A setting that does not exist is an `Error`. 3.x ignored it: check that yours were spelt right.
- `extraColumns` takes an array only; 3.x also took one name as a string.
- From a file in strict mode, `checkBanned` and `checkConfirmed` take a boolean, not `1`.

The setters (`setTable()`, `setCheckBanned()`…) did not change.

### Removed

| 3.x | 4.0.0 |
|---|---|
| `Connector\ConnectorInterface` (deprecated since 3.6.7) | `Contract\ConnectorInterface`: the same interface |
| `PasswordHasherInterface::needsRehash()` (deprecated since 3.7.0) | nothing: the package never called it. Your hasher may keep the method |
| `AuthenticationResult::setStatus()` | build the result with `AuthenticationResult::success()` or `failure()` |

### Changed

- **The user id** may be a string: `getUserId()` returns `int|string|null`. An integer key still comes
  back as an int, also when the driver returns it as text. Any other key comes back whole: 3.x cut it
  to its leading digits (`12ab…` gave 12) or, in `ArrayConnector`, dropped it. If your keys are integers,
  only a type declaration may need the wider type.
- **`final` classes**: `AuthenticationResult`, `AuthenticationException` and `Authentication`. A test
  cannot mock them: build a real result, and mock `Contract\AuthenticationInterface`.
- **`AbstractConnector::DUMMY_HASH`** is typed. A connector that redefines it writes
  `protected const string DUMMY_HASH`; without the type, PHP refuses the class.
- **`AbstractConnector`** has two new protected static methods, `userId()` and `text()`: a connector of
  yours with a method of the same name must match them or rename it.

### Also in 4.0.0

- PHPUnit 13 for the package's own tests.
