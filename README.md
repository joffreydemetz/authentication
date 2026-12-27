# JDZ Authentication

Credential checking through a chain of connectors: fixed credentials, an in-memory user list, a
[jdz/database](https://jdz.joffreydemetz.com/database) table, or connectors of your own.

## Features

- Multiple authentication connectors support
- Type-safe authentication status enum
- Database connector built on [jdz/database](https://jdz.joffreydemetz.com/database), with optional banned / unconfirmed checks
- Array connector (in-memory user list, pluggable password hasher)
- Basic authentication connector
- Extensible connector interface
- An unknown account and a wrong password get the same message and cost the same hashing time
- Comprehensive test suite

## Installation

```bash
composer require jdz/authentication
```

## Requirements

- PHP 8.5 or higher (tested on 8.5 and 8.6); on PHP 8.2 to 8.4, use the 3.7 line (`^3.7`)
- Optional: `jdz/database` (^2.4 or ^3.0) — only needed by `DatabaseConnector`

## Quick Start

```php
use JDZ\Authentication\Authentication;
use JDZ\Authentication\Connector\BasicConnector;

$auth = new Authentication();
$auth->addConnector(new BasicConnector('admin', 'secret123'));

$result = $auth->authenticate([
    'identifier' => 'admin',
    'password' => 'secret123',
]);

if ($result->isSuccess()) {
    echo "Welcome, " . $result->getUsername();
} else {
    echo "Error: " . $result->getMessage();
}
```

Credentials may pass the identifier as `identifier`, `email` or `username` (trimmed);
`"0"` is a valid identifier or password, a number is read as text, any other
non-string as missing. Connectors are tried by descending priority
(`addConnector($connector, $priority)`), then in the order added; a
`USER_NOT_FOUND` result falls through to the next connector, any other failure
stops the chain.

Each connector that does not know the user spends one dummy password check, so
with several connectors an unknown identifier costs one check per connector,
while a user of the first connector costs one: with a single connector (the
usual case) the response time does not tell whether the account exists.

## Connectors

| Connector | Type | Description |
|-----------|------|-------------|
| `Connector\BasicConnector` | `basic` | A single identifier/password pair; a plain password is hashed (bcrypt, cost 12) at the first login, a hashed one is kept as is |
| `Connector\ArrayConnector` | `array` | An in-memory user list (`addUser($identifier, $password, $id, $data)`), hashed through a `Contract\PasswordHasherInterface` you supply (`hash` / `verify`), or compared in plain text |
| `Connector\DatabaseConnector` | `database` | Looks the user up with [jdz/database](https://jdz.joffreydemetz.com/database) (MySQL, MariaDB, PostgreSQL, SQLite) and verifies with `password_verify()` |
| `Connector\AbstractConnector` | — | Base class for your own connectors (see [Writing a connector](#writing-a-connector)) |

`ArrayConnector` stores the users given to its constructor as they are: their
`password` must already be the hasher's hash (or the plain password in plain
mode); `addUser()` hashes for you.

`DatabaseConnector` reads the `#__user` table by default, with the `id`, `email` and
`password` columns. Name the settings you change:

```php
use JDZ\Authentication\Connector\DatabaseConnector;

$connector = new DatabaseConnector(
    $database,                     // JDZ\Database\Contract\DatabaseInterface
    table: 'user',
    idColumn: 'id',                // the user id: an int, or a string (UUID)
    identifierColumn: 'email',
    passwordColumn: 'password',
    extraColumns: ['username', 'firstname', 'lastname'],
    checkBanned: true,             // `banned` column set      -> USER_BANNED
    bannedColumn: 'banned',
    checkConfirmed: true,          // `confirmed` column empty -> USER_NOT_CONFIRMED
    confirmedColumn: 'confirmed',
);

$auth->addConnector($connector, 10);
```

`setTable()`, `setIdentifierColumn()`, `setPasswordColumn()`, `setExtraColumns()`,
`setCheckBanned()` and `setCheckConfirmed()` change them afterwards.

The banned and confirmed checks run after the password: only someone who knows
the password learns that an account is suspended or unconfirmed.

## Writing a connector

Extend `Connector\AbstractConnector`, set `$name` (the result type) and write
`authenticate()` in this order, which keeps an unknown account and a wrong
password alike:

1. look the user up; none: `return $this->createUserNotFoundResult($password);` — it
   verifies the password against a dummy hash, so the lookup costs the same time
   (a plain `createFailureResult(AuthStatusEnum::USER_NOT_FOUND)` answers faster);
2. `verifyPassword($password, $storedHash)`; wrong: `createFailureResult(AuthStatusEnum::INVALID_PASSWORD)`;
3. only then the account checks (`USER_BANNED`, `USER_NOT_CONFIRMED`, `ACCOUNT_LOCKED`);
4. `createSuccessResult($userId, $userData)` (`email`, `username`, `firstname`,
   `lastname` are read from `$userData`); `self::userId($row['id'])` gives the id of a
   database row: an int for an integer, the text for any other key.

Put `#[\SensitiveParameter]` on the parameters that carry the password, as the
connectors here do: an error thrown while you look the user up then does not show it
in its trace.

The dummy hash is bcrypt, cost 12 (`AbstractConnector::DUMMY_HASH`). If your
stored hashes use another algorithm or cost, override `dummyHash()` to return
one of your own format. Example 05 is a complete connector.

## Examples

All examples can be run directly from the command line. Examples 03 and 05 need
the `pdo_sqlite` extension (`php -m | grep -i pdo`).

See the [examples](examples/) directory for detailed examples:

- `01-basic-authentication.php` - Basic authentication
- `02-multiple-connectors.php` - Multiple authentication connectors
- `03-database-authentication.php` - The built-in `DatabaseConnector` on jdz/database (SQLite in memory)
- `04-error-handling.php` - Error handling with exceptions
- `05-custom-connector.php` - A connector of your own on PDO: profile data, account status

Run example:

```bash
php examples/01-basic-authentication.php
```

### 01-basic-authentication.php
**Basic Authentication with BasicConnector**

Demonstrates:
- Creating a basic authentication instance
- Using BasicConnector for simple identifier/password authentication
- Testing various authentication scenarios (valid, invalid, missing credentials)
- Checking authentication status and error messages

**Use Case**: Simple applications with hardcoded or configuration-based credentials.

---

### 02-multiple-connectors.php
**Multiple Authentication Connectors**

Demonstrates:
- Adding multiple connectors to a single authentication instance
- How connectors are tried by priority order
- Authenticating different users with different credentials
- Converting result to array format

**Use Case**: Applications supporting multiple authentication methods or user sources.

---

### 03-database-authentication.php
**Database Authentication with DatabaseConnector**

Demonstrates:
- Opening a jdz/database connection (SQLite in memory, with a table prefix)
- Configuring `DatabaseConnector` with named arguments: table, columns, extra display columns
- The banned and unconfirmed checks
- The outcome of each case: success, wrong password, unknown account, banned, unconfirmed

**Use Case**: Standard web applications with user accounts stored in a database.

---

### 04-error-handling.php
**Error Handling with Exceptions**

Demonstrates:
- Using the built-in AuthenticationException
- Proper exception handling patterns
- Silent mode authentication (without exceptions)
- Custom error message mapping
- Using AuthStatusEnum for detailed error information

**Use Case**: Production applications requiring robust error handling and user-friendly error messages.

**Key Points**:
- Shows how to extract status codes and messages from exceptions
- Demonstrates both exception and return-value error handling patterns
- Custom error message mapping for better UX

---

### 05-custom-connector.php
**A connector of your own**

Demonstrates:
- Extending `AbstractConnector` in the order of [Writing a connector](#writing-a-connector)
- Loading user profile data during authentication
- Checking the account status (active/inactive) after the password
- Custom result data (`$result->set('language', …)`)

It runs on SQLite in memory; the connector is plain PDO, so MySQL or PostgreSQL
only change the DSN.

**Use Case**: A user table or rules that `DatabaseConnector` does not cover.

## Testing

```bash
# Run all tests
composer test

# Or use PHPUnit directly
vendor/bin/phpunit
```

The test suite covers:

- **AuthStatusEnumTest**: the authentication status enum values and methods
- **AuthenticationResultTest**: the authentication result object, factory methods, and toArray() conversion
- **AuthenticationTest**: the main authentication class including credentials normalization, priority, and connector flow
- **Connector/BasicConnectorTest**: the basic connector, including constructor validation and authentication scenarios
- **Connector/ArrayConnectorTest**: the array connector with hashed and plain passwords
- **Connector/DatabaseConnectorTest**: the database connector against a mocked `DatabaseInterface`, including banned / unconfirmed checks
- **Connector/DatabaseConnectorSqliteTest**: the database connector on a real SQLite database, with and without a table prefix

Tests fail on any PHP deprecation.

## Authentication Status

The library uses `AuthStatusEnum` for type-safe status handling:

| Status | Value | Description |
|--------|-------|-------------|
| `FAILURE` | 0 | Authentication failed (generic) |
| `SUCCESS` | 1 | Successful authentication |
| `EMPTY_IDENTIFIER` | 2 | Missing identifier (email/username) in credentials |
| `EMPTY_PASSWORD` | 3 | Missing password in credentials |
| `USER_NOT_FOUND` | 4 | User account not found |
| `INVALID_PASSWORD` | 5 | Invalid password |
| `USER_BANNED` | 6 | Account has been suspended |
| `USER_NOT_CONFIRMED` | 7 | Email not confirmed |
| `ACCOUNT_LOCKED` | 8 | Account locked due to failed attempts — for your own connectors: nothing in this package counts attempts or returns it |

Each status provides:
- `value` - Returns the integer status code
- `message()` - Returns the descriptive error message
- `isSuccess()` - Returns true only for SUCCESS status
- `name` - The enum case name (e.g., "SUCCESS", "INVALID_PASSWORD")

Example usage:
```php
$result = $auth->authenticate($credentials);

if ($result->isSuccess()) {
    echo "User ID: " . $result->getUserId();
    echo "Email: " . $result->getEmail();
} else {
    echo "Status Code: " . $result->getStatus()->value;      // 5
    echo "Message: " . $result->getStatus()->message();      // "Invalid credentials" (USER_NOT_FOUND says the same)
    echo "Name: " . $result->getStatus()->name;              // "INVALID_PASSWORD"
}
```

## AuthenticationResult

The `AuthenticationResult` object provides the following methods:

```php
$result->isSuccess();       // bool - Check if authentication succeeded
$result->getStatus();       // AuthStatusEnum - Get the status enum
$result->getMessage();      // string - Get error message (or status message)
$result->getUserId();       // int|string|null - Get user ID (if available)
$result->getIdentifier();   // string - Get the identifier used
$result->getEmail();        // string - Get user email
$result->getUsername();     // string - Get username
$result->getFirstname();    // string - Get first name
$result->getLastname();     // string - Get last name
$result->getFullname();     // string - Get full name (or fallback to email/identifier)
$result->getType();         // string - Get connector type (e.g., "basic", "database")
$result->get($key);         // mixed - Get custom data
$result->toArray();         // array - Convert to array
```

## Changelog

See [CHANGELOG.md](CHANGELOG.md); [UPGRADE.md](UPGRADE.md) shows how to move from 3.x to 4.0.0.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
