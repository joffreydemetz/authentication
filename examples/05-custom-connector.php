<?php

/**
 * Example 5: A connector of your own (PDO, user data, account status)
 *
 * When DatabaseConnector does not fit (another schema, other rules), extend
 * AbstractConnector. Keep its order, which hides whether an account exists:
 *   1. no user: return createUserNotFoundResult($password) (it spends the same hashing time);
 *   2. verify the password;
 *   3. only then check the account status (inactive, banned...);
 *   4. build the success result.
 *
 * It runs on SQLite in memory (pdo_sqlite); the connector itself is plain PDO, so MySQL
 * or PostgreSQL only change the PDO DSN.
 */

require_once __DIR__ . '/../vendor/autoload.php';

use JDZ\Authentication\Authentication;
use JDZ\Authentication\AuthenticationResult;
use JDZ\Authentication\AuthStatusEnum;
use JDZ\Authentication\Connector\AbstractConnector;

/**
 * A PDO connector loading the user's profile and refusing inactive accounts
 */
class PdoProfileConnector extends AbstractConnector
{
    protected string $name = 'pdo';
    protected \PDO $pdo;
    protected string $table;
    protected string $identifierColumn;
    protected string $passwordColumn;

    public function __construct(\PDO $pdo, array $config = [])
    {
        $this->pdo = $pdo;
        $this->table = $config['table'] ?? 'users';
        $this->identifierColumn = $config['identifier_column'] ?? 'email';
        $this->passwordColumn = $config['password_column'] ?? 'password';
    }

    public function authenticate(array $credentials): AuthenticationResult
    {
        $identifier = $credentials['identifier'] ?? '';
        $password = $credentials['password'] ?? '';

        $user = $this->findUser($identifier);

        if ($user === null) {
            // not createFailureResult(): the dummy check makes an unknown account cost
            // the same time as a wrong password
            return $this->createUserNotFoundResult($password);
        }

        $hashedPassword = (string) ($user[$this->passwordColumn] ?? '');

        if (!$this->verifyPassword($password, $hashedPassword)) {
            return $this->createFailureResult(AuthStatusEnum::INVALID_PASSWORD);
        }

        // the status after the password: an anonymous visitor must not learn that the
        // account exists and is disabled
        if (isset($user['active']) && !$user['active']) {
            return $this->createFailureResult(AuthStatusEnum::USER_BANNED);
        }

        $result = $this->createSuccessResult(
            isset($user['id']) ? (int) $user['id'] : null,
            $user,
        );

        // Add language preference to custom data
        if (isset($user['language'])) {
            $result->set('language', $user['language']);
        }

        return $result;
    }

    protected function findUser(string $identifier): ?array
    {
        $columns = array_unique([
            'id',
            $this->identifierColumn,
            $this->passwordColumn,
            'email',
            'username',
            'firstname',
            'lastname',
            'language',
            'active',
        ]);

        $columnList = implode(', ', $columns);

        $sql = "SELECT {$columnList}
                FROM {$this->table}
                WHERE {$this->identifierColumn} = :identifier";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute(['identifier' => $identifier]);
        $result = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $result ?: null;
    }
}

echo "=== Custom Connector Example ===\n\n";

// Check if SQLite PDO driver is available
if (!in_array('sqlite', \PDO::getAvailableDrivers())) {
    echo "SQLite PDO driver is not available.\n";
    echo "This example requires PDO SQLite extension.\n\n";
    echo "Available PDO drivers: " . implode(', ', \PDO::getAvailableDrivers()) . "\n\n";
    echo "To run this example:\n";
    echo "1. Enable pdo_sqlite in php.ini, OR\n";
    echo "2. Modify this example to use MySQL/PostgreSQL\n\n";
    echo "The connector is plain PDO: only the DSN changes for MySQL or PostgreSQL.\n";
    exit(1);
}

try {
    // An in-memory SQLite database
    echo "1. Setting up database...\n";
    $pdo = new \PDO('sqlite::memory:', null, null, [
        \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
        \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
    ]);

    // Create users table with additional fields
    $pdo->exec("
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email VARCHAR(255) NOT NULL UNIQUE,
            username VARCHAR(255),
            password VARCHAR(255) NOT NULL,
            firstname VARCHAR(100) NOT NULL,
            lastname VARCHAR(100) NOT NULL,
            language VARCHAR(10) DEFAULT 'en-US',
            active INTEGER DEFAULT 1
        )
    ");

    // Insert test users
    echo "2. Creating test users...\n";
    $stmt = $pdo->prepare("
        INSERT INTO users (email, username, password, firstname, lastname, language, active)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ");

    $users = [
        ['admin@example.com', 'admin', password_hash('admin123', PASSWORD_DEFAULT), 'Admin', 'User', 'en-US', 1],
        ['john@example.com', 'john', password_hash('john123', PASSWORD_DEFAULT), 'John', 'Doe', 'en-US', 1],
        ['marie@example.com', 'marie', password_hash('marie123', PASSWORD_DEFAULT), 'Marie', 'Dupont', 'fr-FR', 1],
        ['inactive@example.com', 'inactive', password_hash('test123', PASSWORD_DEFAULT), 'Inactive', 'User', 'en-US', 0],
    ];

    foreach ($users as $user) {
        $stmt->execute($user);
        echo "   - Created: {$user[3]} {$user[4]} ({$user[0]})\n";
    }

    // Setup authentication
    echo "\n3. Configuring authentication...\n";
    $auth = new Authentication();

    $dbConnector = new PdoProfileConnector($pdo, [
        'table' => 'users',
        'identifier_column' => 'email',
        'password_column' => 'password',
    ]);

    $auth->addConnector($dbConnector);

    // Test authentication with user data
    echo "\n4. Testing authentication...\n\n";

    $credentials = [
        'identifier' => 'marie@example.com',
        'password' => 'marie123',
    ];

    echo "Authenticating: {$credentials['identifier']}\n";
    $result = $auth->authenticate($credentials);

    if ($result->isSuccess()) {
        echo "✓ Authentication successful!\n\n";
        echo "User Details:\n";
        echo "  - User ID: {$result->getUserId()}\n";
        echo "  - Identifier: {$result->getIdentifier()}\n";
        echo "  - Email: {$result->getEmail()}\n";
        echo "  - Full Name: {$result->getFullname()}\n";
        echo "  - First Name: {$result->getFirstname()}\n";
        echo "  - Last Name: {$result->getLastname()}\n";
        echo "  - Language: {$result->get('language')}\n";
        echo "  - Type: {$result->getType()}\n";
    } else {
        echo "✗ Authentication failed\n";
        echo "  Status: {$result->getStatus()->message()}\n";
    }

    // An inactive user: refused after a correct password only
    echo "\n\n5. Testing inactive user...\n";
    $result = $auth->authenticate(['identifier' => 'inactive@example.com', 'password' => 'wrong']);
    echo "With a wrong password: {$result->getStatus()->name} ({$result->getMessage()})\n";
    $credentials = [
        'identifier' => 'inactive@example.com',
        'password' => 'test123',
    ];

    echo "Authenticating: {$credentials['identifier']}\n";
    $result = $auth->authenticate($credentials);

    if ($result->isSuccess()) {
        echo "✓ Authentication successful!\n";
    } else {
        echo "✗ Authentication failed (inactive users cannot login)\n";
        echo "  Status: {$result->getStatus()->message()}\n";
    }

    // Show full response array
    echo "\n\n6. Complete Response Array:\n";
    $credentials = ['identifier' => 'john@example.com', 'password' => 'john123'];
    $result = $auth->authenticate($credentials);
    print_r($result->toArray());
} catch (\PDOException $e) {
    echo "Database Error: " . $e->getMessage() . "\n";
} catch (\Exception $e) {
    echo "Error: " . $e->getMessage() . "\n";
}
