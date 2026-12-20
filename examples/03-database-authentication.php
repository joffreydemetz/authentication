<?php

/**
 * Example 3: Database authentication with the built-in DatabaseConnector
 *
 * DatabaseConnector looks the user up through jdz/database (here an in-memory SQLite
 * database; MySQL, MariaDB and PostgreSQL work the same), verifies the password with
 * password_verify(), then refuses banned or unconfirmed accounts when asked to.
 *
 * Needs jdz/database (a development dependency of this package) and pdo_sqlite.
 */

require_once __DIR__ . '/../vendor/autoload.php';

use JDZ\Authentication\Authentication;
use JDZ\Authentication\Connector\DatabaseConnector;
use JDZ\Database\DatabaseFactory;

echo "=== Database Authentication Example ===\n\n";

if (!DatabaseFactory::isDriverAvailable('sqlite')) {
    echo "This example needs the pdo_sqlite extension (php -m | grep -i pdo).\n";
    exit(1);
}

// 1. A database with a user table (`#__` is replaced by the table prefix)
$db = DatabaseFactory::create([
    'driver' => 'sqlite',
    'dbname' => ':memory:',
    'tblprefix' => 'app_',
]);

$db->setQuery('CREATE TABLE #__user (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    username TEXT,
    firstname TEXT,
    lastname TEXT,
    banned INTEGER NOT NULL DEFAULT 0,
    confirmed INTEGER NOT NULL DEFAULT 1
)');
$db->execute();

echo "1. Creating users...\n";
$users = [
    ['admin@example.com', 'admin123', 'admin', 'Admin', 'User', 0, 1],
    ['john@example.com', 'john123', 'john', 'John', 'Doe', 0, 1],
    ['banned@example.com', 'banned123', 'banned', 'Banned', 'User', 1, 1],
    ['new@example.com', 'new123', 'new', 'New', 'User', 0, 0],
];

foreach ($users as [$email, $password, $username, $firstname, $lastname, $banned, $confirmed]) {
    $db->setQuery('INSERT INTO #__user (email, password, username, firstname, lastname, banned, confirmed)
        VALUES (:email, :password, :username, :firstname, :lastname, :banned, :confirmed)')
        ->bindValue(':email', $email)
        ->bindValue(':password', password_hash($password, PASSWORD_DEFAULT))
        ->bindValue(':username', $username)
        ->bindValue(':firstname', $firstname)
        ->bindValue(':lastname', $lastname)
        ->bindValue(':banned', $banned)
        ->bindValue(':confirmed', $confirmed);
    $db->execute();
    echo "   - {$email}\n";
}

// 2. The connector: table and columns (the defaults are shown), the checks to run
echo "\n2. Setting up authentication...\n";
$connector = (new DatabaseConnector($db))
    ->setTable('user')                 // #__user
    ->setIdentifierColumn('email')
    ->setPasswordColumn('password')
    ->setExtraColumns(['username', 'firstname', 'lastname'])
    ->setCheckBanned(true)             // `banned` set      -> USER_BANNED
    ->setCheckConfirmed(true);         // `confirmed` empty -> USER_NOT_CONFIRMED

// the same settings as an options array:
// new DatabaseConnector($db, ['table' => 'user', 'extraColumns' => [...], 'checkBanned' => true, ...]);

$auth = (new Authentication())->addConnector($connector);

// 3. Logins
echo "\n3. Testing authentication...\n\n";
$tests = [
    ['admin@example.com', 'admin123'],
    ['john@example.com', 'wrongpass'],
    ['unknown@example.com', 'test123'],
    ['banned@example.com', 'banned123'],
    ['banned@example.com', 'wrongpass'],
    ['new@example.com', 'new123'],
];

foreach ($tests as [$identifier, $password]) {
    $result = $auth->authenticate(['identifier' => $identifier, 'password' => $password]);

    echo "{$identifier} / {$password}\n";
    echo $result->isSuccess()
        ? "  ✓ Welcome {$result->getFullname()} (id {$result->getUserId()}, type {$result->getType()})\n\n"
        : "  ✗ {$result->getStatus()->name}: {$result->getMessage()}\n\n";
}

echo "Notes:\n";
echo "- an unknown account and a wrong password get the same message, and cost the same\n";
echo "  hashing time: a visitor cannot tell whether the account exists;\n";
echo "- the banned and confirmed checks run after the password: only the account's owner\n";
echo "  learns that it is suspended or unconfirmed.\n";
